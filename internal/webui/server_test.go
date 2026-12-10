package webui

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"netgate/internal/backend"
	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

// fakeProber sends IPv4 through an NL VPN tunnel and IPv6 through the RU ISP.
type fakeProber struct{ vpn, isp egress.Info }

func (f *fakeProber) Visible(_ context.Context, dst netip.Addr) (egress.Info, error) {
	if dst.Is4() {
		return f.vpn, nil
	}
	return f.isp, nil
}
func (f *fakeProber) Interface(_ context.Context, iface string, _ int) (egress.Info, error) {
	if iface == f.vpn.Interface {
		return f.vpn, nil
	}
	return f.isp, nil
}
func (f *fakeProber) Source(context.Context) (egress.Info, error)        { return f.isp, nil }
func (f *fakeProber) SourceCached() (egress.Info, bool)                  { return f.isp, true }
func (f *fakeProber) Proxy(context.Context, string) (egress.Info, error) { return f.vpn, nil }
func (f *fakeProber) Snapshot() []egress.Info                            { return []egress.Info{f.vpn, f.isp} }

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips, ok := r[host]; ok {
		return ips, nil
	}
	return nil, errors.New("no such host")
}

const testConfig = `
expected_countries: [NL]
rules:
  - name: ai
    check: visible
    match: [chatgpt.com]
`

type env struct {
	t         *testing.T
	cfgPath   string
	tokenFile string
	token     string
	engine    *policy.Engine
	events    *eventlog.Writer
	srv       *Server
	ts        *httptest.Server
	client    *http.Client
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, cfgPath: filepath.Join(dir, "netgate.yaml"), tokenFile: filepath.Join(dir, "secret", "ui-token")}
	if err := os.WriteFile(e.cfgPath, []byte(testConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if e.events, err = eventlog.Open(filepath.Join(dir, "events.jsonl"), 0, 100); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.events.Close() })
	p := &fakeProber{
		vpn: egress.Info{Interface: "utun4", Family: 4, PublicIP: netip.MustParseAddr("185.1.1.1"), Country: "NL"},
		isp: egress.Info{Interface: "en0", Family: 6, PublicIP: netip.MustParseAddr("95.2.2.2"), Country: "RU", ProviderCountry: "RU"},
	}
	e.engine = policy.New(cfg, p, nil, e.events, nil)
	e.engine.Resolver = fakeResolver{"chatgpt.com": {netip.MustParseAddr("104.18.1.1"), netip.MustParseAddr("2606:4700::1")}}
	e.engine.ProcessLookup = nil

	e.srv, err = New(Deps{
		Engine: e.engine, Events: e.events, Prober: p, TokenFile: e.tokenFile, Version: "test",
		Backends: func() []backend.Status { return []backend.Status{{Name: "proxy", Active: true}} },
		Programs: func() ([]procinfo.Program, error) {
			return []procinfo.Program{{Entry: "Telegram", Name: "Telegram", Kind: "app", Category: procinfo.CatChat, Processes: 2, Names: []string{"Telegram"}, Sockets: 3, User: true}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(e.tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	e.token = strings.TrimSpace(string(tok))
	e.ts = httptest.NewServer(e.srv.Handler())
	t.Cleanup(e.ts.Close)
	e.client = &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return e
}

// do sends a request; mod may adjust it (auth, headers, Host) before sending.
func (e *env) do(method, path, body string, mod ...func(*http.Request)) *http.Response {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, m := range mod {
		m(req)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func (e *env) bearer(r *http.Request) { r.Header.Set("Authorization", "Bearer "+e.token) }

func jsonBody(r *http.Request) { r.Header.Set("Content-Type", "application/json") }

func header(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }

func expectStatus(t *testing.T, resp *http.Response, want int) []byte {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s: status %d, want %d; body: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, want, b)
	}
	return b
}

func decode[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return v
}

func TestHostCheck(t *testing.T) {
	e := newEnv(t)
	_, port, _ := net.SplitHostPort(e.ts.Listener.Addr().String())
	setHost := func(h string) func(*http.Request) { return func(r *http.Request) { r.Host = h } }

	for _, h := range []string{"evil.com:" + port, "127.0.0.1.nip.io:" + port, "127.0.0.1:1", "localhost", "10.0.0.1:" + port} {
		expectStatus(t, e.do("GET", "/api/status", "", e.bearer, setHost(h)), http.StatusForbidden)
		expectStatus(t, e.do("GET", "/assets/favicon.svg", "", setHost(h)), http.StatusForbidden)
	}
	for _, h := range []string{"localhost:" + port, "LocalHost:" + port, "[::1]:" + port, "127.0.0.1:" + port} {
		expectStatus(t, e.do("GET", "/api/status", "", e.bearer, setHost(h)), http.StatusOK)
	}

	// Without a connection (ResponseRecorder) the port cannot be verified,
	// but the name still has to be a loopback one.
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "http://evil.com/assets/favicon.svg", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("recorder with evil Host: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "http://localhost:8900/assets/favicon.svg", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("recorder with localhost Host: %d", rec.Code)
	}
}

func TestTokenFile(t *testing.T) {
	e := newEnv(t)
	if !validToken(e.token) {
		t.Fatalf("token %q is not 64 hex chars", e.token)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(e.tokenFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("token file mode %o, want 600", perm)
		}
	}
	// Reused by the next start.
	s2, err := New(Deps{Engine: e.engine, TokenFile: e.tokenFile})
	if err != nil {
		t.Fatal(err)
	}
	if s2.token != e.token {
		t.Fatal("token not reused from file")
	}
	// Garbage is replaced.
	os.WriteFile(e.tokenFile, []byte("not a token"), 0o600)
	s3, err := New(Deps{Engine: e.engine, TokenFile: e.tokenFile})
	if err != nil {
		t.Fatal(err)
	}
	if s3.token == e.token || !validToken(s3.token) {
		t.Fatalf("invalid token file not regenerated: %q", s3.token)
	}
	if b, _ := os.ReadFile(e.tokenFile); strings.TrimSpace(string(b)) != s3.token {
		t.Fatal("regenerated token not persisted")
	}
	// No file: in-memory token.
	s4, err := New(Deps{Engine: e.engine})
	if err != nil || !validToken(s4.token) {
		t.Fatalf("in-memory token: %q, %v", s4.token, err)
	}
	if _, err := New(Deps{}); err == nil {
		t.Fatal("New without Engine should fail")
	}
}

func TestAuth(t *testing.T) {
	e := newEnv(t)

	expectStatus(t, e.do("GET", "/api/status", ""), http.StatusUnauthorized)
	expectStatus(t, e.do("GET", "/api/status", "", header("Authorization", "Bearer "+strings.Repeat("0", 64))), http.StatusUnauthorized)
	expectStatus(t, e.do("GET", "/api/config", "", header("Cookie", cookieName+"=nope")), http.StatusUnauthorized)
	expectStatus(t, e.do("GET", "/api/status", "", e.bearer), http.StatusOK)

	login := string(expectStatus(t, e.do("GET", "/", ""), http.StatusUnauthorized))
	if !strings.Contains(login, "netgate run") || !strings.Contains(login, "netgate ui") {
		t.Fatalf("login page does not explain how to log in: %s", login)
	}
	expectStatus(t, e.do("GET", "/?token=bad", ""), http.StatusUnauthorized)

	resp := e.do("GET", "/?token="+e.token, "")
	expectStatus(t, resp, http.StatusSeeOther)
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("redirect to %q", loc)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != e.token || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("bad login cookie: %+v (Set-Cookie %q)", cookie, resp.Header.Get("Set-Cookie"))
	}
	withCookie := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie.Value}) }

	st := decode[map[string]any](t, expectStatus(t, e.do("GET", "/api/status", "", withCookie), http.StatusOK))
	if st["version"] != "test" {
		t.Fatalf("status: %v", st)
	}
	resp = e.do("GET", "/", "", withCookie)
	page := string(expectStatus(t, resp, http.StatusOK))
	if !strings.Contains(page, "/assets/js/app.js") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("index page not served: %s", page)
	}

	// Unknown API paths and methods answer in JSON, after auth.
	expectStatus(t, e.do("GET", "/api/nope", ""), http.StatusUnauthorized)
	b := expectStatus(t, e.do("GET", "/api/nope", "", e.bearer), http.StatusNotFound)
	if decode[apiError](t, b).Error == "" {
		t.Fatalf("404 body: %s", b)
	}
	expectStatus(t, e.do("DELETE", "/api/config", "{}", e.bearer, jsonBody), http.StatusMethodNotAllowed)
	expectStatus(t, e.do("GET", "/nope", "", withCookie), http.StatusNotFound)
}

func TestStatus(t *testing.T) {
	e := newEnv(t)
	resp := e.do("GET", "/api/status", "", e.bearer)
	b := expectStatus(t, resp, http.StatusOK)
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("API Cache-Control %q", cc)
	}
	type statusView struct {
		Source            *egress.Info     `json:"source"`
		Interfaces        []egress.Info    `json:"interfaces"`
		Backends          []backend.Status `json:"backends"`
		ExpectedCountries []string         `json:"expected_countries"`
		RuleCount         int              `json:"rule_count"`
		ConfigPath        string           `json:"config_path"`
		EventsEnabled     bool             `json:"events_enabled"`
	}
	st := decode[statusView](t, b)
	if st.Source == nil || st.Source.Country != "RU" || len(st.Interfaces) != 2 || len(st.Backends) != 1 ||
		len(st.ExpectedCountries) != 1 || st.RuleCount != 1 || st.ConfigPath != e.cfgPath || !st.EventsEnabled {
		t.Fatalf("status: %s", b)
	}

	// Optional dependencies may be missing; lists stay lists.
	s, err := New(Deps{Engine: e.engine})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "http://127.0.0.1:8900/api/status", nil)
	req.Header.Set("Authorization", "Bearer "+s.token)
	s.Handler().ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"interfaces":[]`) || !strings.Contains(body, `"backends":[]`) || !strings.Contains(body, `"source":null`) {
		t.Fatalf("status without deps: %d %s", rec.Code, body)
	}
}

func TestPutConfig(t *testing.T) {
	e := newEnv(t)
	orig := string(expectStatus(t, e.do("GET", "/api/config", "", e.bearer), http.StatusOK))

	expectStatus(t, e.do("PUT", "/api/config", orig, e.bearer, header("Content-Type", "text/plain")), http.StatusUnsupportedMediaType)
	expectStatus(t, e.do("PUT", "/api/config", orig, e.bearer), http.StatusUnsupportedMediaType)
	expectStatus(t, e.do("PUT", "/api/config", orig, e.bearer, jsonBody, header("Origin", "http://evil.com")), http.StatusForbidden)
	expectStatus(t, e.do("PUT", "/api/config", orig, e.bearer, jsonBody, header("Sec-Fetch-Site", "cross-site")), http.StatusForbidden)
	expectStatus(t, e.do("PUT", "/api/config", orig, jsonBody), http.StatusUnauthorized)

	// Validation errors come back as a list.
	cfg := decode[map[string]any](t, []byte(orig))
	cfg["expected_countries"] = []string{"Netherlands"}
	cfg["rules"] = []map[string]any{{"name": "x", "action": "maybe", "match": []string{"x.com"}}}
	bad, _ := json.Marshal(cfg)
	b := expectStatus(t, e.do("PUT", "/api/config", string(bad), e.bearer, jsonBody), http.StatusBadRequest)
	ae := decode[apiError](t, b)
	if len(ae.Errors) < 2 || !strings.Contains(ae.Error, "expected_countries") || !strings.Contains(ae.Error, "action must be") {
		t.Fatalf("validation errors: %s", b)
	}
	b = expectStatus(t, e.do("PUT", "/api/config", `{"bogus": 1}`, e.bearer, jsonBody), http.StatusBadRequest)
	if ae := decode[apiError](t, b); len(ae.Errors) != 1 || !strings.Contains(ae.Error, "bogus") {
		t.Fatalf("unknown field: %s", b)
	}
	if got, _ := os.ReadFile(e.cfgPath); string(got) != testConfig {
		t.Fatalf("rejected config was written:\n%s", got)
	}

	// A valid change is saved, reloadable and applied.
	var c config.Config
	if err := json.Unmarshal([]byte(orig), &c); err != nil {
		t.Fatal(err)
	}
	c.Rules = append(c.Rules, config.Rule{Name: "bank", Action: "check", Countries: []string{"ru"}, Check: "source", Match: []string{"bank.ru"}})
	c.Timezone = config.TimezoneConfig{Mode: "apply", ExitIP: "192.0.2.1", Zone: "Europe/Berlin", Gate: true}
	good, _ := json.Marshal(&c)
	host := strings.TrimPrefix(e.ts.URL, "http://")
	b = expectStatus(t, e.do("PUT", "/api/config", string(good), e.bearer, header("Content-Type", "application/json; charset=utf-8"), header("Origin", "http://"+host)), http.StatusOK)
	saved := decode[config.Config](t, b)
	if len(saved.Rules) != 2 || saved.Rules[1].Countries[0] != "RU" {
		t.Fatalf("response config not normalized: %s", b)
	}
	loaded, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatalf("saved config does not load: %v", err)
	}
	if len(loaded.Rules) != 2 || loaded.Rules[1].Name != "bank" || loaded.Rules[1].Countries[0] != "RU" || loaded.Rules[1].Check != "source" {
		t.Fatalf("saved rules: %+v", loaded.Rules)
	}
	if saved.Timezone != c.Timezone || loaded.Timezone != c.Timezone || e.engine.Config().Timezone != c.Timezone {
		t.Fatal("timezone rule lost across save/reload")
	}
	if live := e.engine.Config(); len(live.Rules) != 2 || live.Path != e.cfgPath || live.Rules[1].Matcher == nil {
		t.Fatalf("engine not updated: %+v", live.Rules)
	}
}

func TestEvents(t *testing.T) {
	e := newEnv(t)
	t0 := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	for i, h := range []string{"a.test", "b.test", "c.test"} {
		e.events.Write(eventlog.Event{Time: t0.Add(time.Duration(i) * time.Second), Verdict: "block", Host: h, Port: 443})
	}
	hosts := func(q string) string {
		t.Helper()
		var hs []string
		for _, ev := range decode[[]eventlog.Event](t, expectStatus(t, e.do("GET", "/api/events"+q, "", e.bearer), http.StatusOK)) {
			hs = append(hs, ev.Host)
		}
		return strings.Join(hs, ",")
	}
	if got := hosts(""); got != "c.test,b.test,a.test" {
		t.Fatalf("events: %s", got)
	}
	if got := hosts("?limit=2"); got != "c.test,b.test" {
		t.Fatalf("limit=2: %s", got)
	}
	before := url.QueryEscape(t0.Add(2 * time.Second).Format(time.RFC3339Nano))
	if got := hosts("?before=" + before); got != "b.test,a.test" {
		t.Fatalf("before: %s", got)
	}
	if got := hosts("?limit=1&before=" + before); got != "b.test" {
		t.Fatalf("limit+before: %s", got)
	}
	if got := hosts("?before=" + url.QueryEscape(t0.Format(time.RFC3339Nano))); got != "" {
		t.Fatalf("nothing before the first: %s", got)
	}
	if b := expectStatus(t, e.do("GET", "/api/events?before=2026-01-01T00:00:00Z", "", e.bearer), http.StatusOK); strings.TrimSpace(string(b)) != "[]" {
		t.Fatalf("empty result must be [], got %s", b)
	}
	expectStatus(t, e.do("GET", "/api/events?before=yesterday", "", e.bearer), http.StatusBadRequest)
	expectStatus(t, e.do("GET", "/api/events?limit=x", "", e.bearer), http.StatusBadRequest)
}

// readUntil reads SSE lines until one satisfies ok.
func readUntil(t *testing.T, r *bufio.Reader, ok func(string) bool) string {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended: %v", err)
		}
		if line = strings.TrimRight(line, "\n"); ok(line) {
			return line
		}
	}
}

func TestEventStream(t *testing.T) {
	old := keepaliveInterval
	keepaliveInterval = 50 * time.Millisecond
	t.Cleanup(func() { keepaliveInterval = old })
	e := newEnv(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/api/events/stream", nil)
	e.bearer(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	r := bufio.NewReader(resp.Body)
	readUntil(t, r, func(l string) bool { return l == ": connected" })
	readUntil(t, r, func(l string) bool { return l == ": ping" })

	e.events.Write(eventlog.Event{Time: time.Now().UTC(), Verdict: eventlog.VerdictBlock, Host: "x.test", Port: 443, Reason: "test"})
	line := readUntil(t, r, func(l string) bool { return strings.HasPrefix(l, "data: ") })
	ev := decode[eventlog.Event](t, []byte(strings.TrimPrefix(line, "data: ")))
	if ev.Host != "x.test" || ev.Verdict != eventlog.VerdictBlock {
		t.Fatalf("streamed event: %+v", ev)
	}
}

func TestCheck(t *testing.T) {
	e := newEnv(t)
	b := expectStatus(t, e.do("POST", "/api/check", `{"host": "chatgpt.com", "port": 443}`, e.bearer, jsonBody), http.StatusOK)
	res := decode[policy.Result](t, b)
	// IPv4 via the NL tunnel passes, IPv6 via RU does not.
	if !res.Allow || len(res.Checks) != 2 || len(res.Targets) != 1 || res.Event.Rule != "ai" {
		t.Fatalf("check: %s", b)
	}
	if n := len(e.events.Recent(0)); n != 0 {
		t.Fatalf("check was recorded: %d events", n)
	}

	b = expectStatus(t, e.do("POST", "/api/check", `{"host": " chatgpt.com:8443 "}`, e.bearer, jsonBody), http.StatusOK)
	if res := decode[policy.Result](t, b); res.Event.Port != 8443 || res.Event.Host != "chatgpt.com" {
		t.Fatalf("host:port: %+v", res.Event)
	}
	b = expectStatus(t, e.do("POST", "/api/check", `{"host": "[2606:4700::1]:80"}`, e.bearer, jsonBody), http.StatusOK)
	if res := decode[policy.Result](t, b); res.Allow || res.Event.Port != 80 {
		t.Fatalf("IPv6 via RU should be blocked: %s", b)
	}
	expectStatus(t, e.do("POST", "/api/check", `{"host": "  "}`, e.bearer, jsonBody), http.StatusBadRequest)
	expectStatus(t, e.do("POST", "/api/check", `{"host": "a.test", "port": 70000}`, e.bearer, jsonBody), http.StatusBadRequest)
	expectStatus(t, e.do("POST", "/api/check", `{"host": "a.test:x"}`, e.bearer, jsonBody), http.StatusBadRequest)
	expectStatus(t, e.do("POST", "/api/check", `not json`, e.bearer, jsonBody), http.StatusBadRequest)

	// The check taught the DNS map about chatgpt.com.
	type dnsView struct {
		Total int       `json:"total"`
		Items []dnsItem `json:"items"`
	}
	dns := decode[dnsView](t, expectStatus(t, e.do("GET", "/api/dns?q=ChatGPT", "", e.bearer), http.StatusOK))
	if dns.Total != 1 || dns.Items[0].Domain != "chatgpt.com" || strings.Join(dns.Items[0].IPs, ",") != "104.18.1.1,2606:4700::1" {
		t.Fatalf("dns: %+v", dns)
	}
	b = expectStatus(t, e.do("GET", "/api/dns?q=104.18", "", e.bearer), http.StatusOK)
	if !strings.Contains(string(b), "chatgpt.com") {
		t.Fatalf("dns by IP: %s", b)
	}
	b = expectStatus(t, e.do("GET", "/api/dns?q=nothing", "", e.bearer), http.StatusOK)
	if !strings.Contains(string(b), `"items":[]`) {
		t.Fatalf("dns no match: %s", b)
	}
}

func TestParseTarget(t *testing.T) {
	for _, tc := range []struct {
		in, host string
		port     int
		want     uint16
	}{
		{"example.com", "example.com", 0, 443},
		{"example.com:8080", "example.com", 0, 8080},
		{"example.com:8080", "example.com", 25, 25},
		{"2001:db8::1", "2001:db8::1", 0, 443},
		{"[2001:db8::1]", "2001:db8::1", 0, 443},
		{"[2001:db8::1]:22", "2001:db8::1", 0, 22},
		{"https://chatgpt.com/c/1", "chatgpt.com", 0, 443},
		{"http://example.com/", "example.com", 0, 80},
		{"http://example.com:81/", "example.com", 0, 81},
	} {
		h, p, err := parseTarget(tc.in, tc.port)
		if err != nil || h != tc.host || p != tc.want {
			t.Errorf("parseTarget(%q, %d) = %q, %d, %v; want %q, %d", tc.in, tc.port, h, p, err, tc.host, tc.want)
		}
	}
}

func TestStaticAssets(t *testing.T) {
	e := newEnv(t)
	resp := e.do("GET", "/assets/favicon.svg", "")
	expectStatus(t, resp, http.StatusOK)
	h := resp.Header
	if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'self'") || h.Get("X-Frame-Options") != "DENY" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("asset headers: %v", h)
	}
	// Every page carries the CSP, including the login page.
	if csp := e.do("GET", "/", "").Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("login page CSP %q", csp)
	}
	if _, err := os.Stat("static/js/app.js"); err == nil {
		resp := e.do("GET", "/assets/js/app.js", "")
		expectStatus(t, resp, http.StatusOK)
		if ct := resp.Header.Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
			t.Fatalf("app.js Content-Type %q", ct)
		}
	}
	expectStatus(t, e.do("GET", "/assets/nope.css", ""), http.StatusNotFound)
	expectStatus(t, e.do("GET", "/assets/", ""), http.StatusNotFound)
	expectStatus(t, e.do("GET", "/assets/js", ""), http.StatusNotFound)
}

func TestTimezoneModeTextDescribesRestore(t *testing.T) {
	js, err := staticFS.ReadFile("static/js/settings.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, option := range []string{"'off', 'Выключено', 'Восстановить исходный", "'preview', 'Только журнал', 'Восстановить исходный"} {
		if !strings.Contains(string(js), option) {
			t.Errorf("missing restore message for %s", option)
		}
	}
}

func TestLoginURL(t *testing.T) {
	e := newEnv(t)
	for in, want := range map[string]string{
		"127.0.0.1:8900": "http://127.0.0.1:8900/?token=",
		"0.0.0.0:8900":   "http://127.0.0.1:8900/?token=",
		":8900":          "http://127.0.0.1:8900/?token=",
		"[::]:8900":      "http://127.0.0.1:8900/?token=",
		"[::1]:8900":     "http://[::1]:8900/?token=",
		"localhost:9000": "http://localhost:9000/?token=",
	} {
		if got := e.srv.LoginURL(in); got != want+e.token {
			t.Errorf("LoginURL(%q) = %q", in, got)
		}
	}
}

func TestServeShutdown(t *testing.T) {
	e := newEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- e.srv.Serve(ctx, ln) }()

	// An open event stream must not hold up shutdown.
	req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/api/events/stream", nil)
	e.bearer(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	readUntil(t, r, func(l string) bool { return l == ": connected" })

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve returned %v after cancel", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
	if _, err := io.ReadAll(r); err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Logf("stream closed with %v", err)
	}
}

func TestPauseResume(t *testing.T) {
	e := newEnv(t)
	resp := e.do("POST", "/api/pause", `{"minutes":15}`, e.bearer, jsonBody)
	st := decode[map[string]any](t, expectStatus(t, resp, http.StatusOK))
	if st["paused"] != true || st["until"] == nil {
		t.Fatalf("pause response = %v", st)
	}
	status := decode[map[string]any](t, expectStatus(t, e.do("GET", "/api/status", "", e.bearer), http.StatusOK))
	if p, _ := status["pause"].(map[string]any); p["paused"] != true {
		t.Fatalf("status.pause = %v", status["pause"])
	}
	expectStatus(t, e.do("POST", "/api/pause", `{"minutes":-1}`, e.bearer, jsonBody), http.StatusBadRequest)
	expectStatus(t, e.do("POST", "/api/pause", `{"minutes":15}`, jsonBody), http.StatusUnauthorized)

	resp = e.do("POST", "/api/resume", `{}`, e.bearer, jsonBody)
	if st := decode[map[string]any](t, expectStatus(t, resp, http.StatusOK)); st["paused"] != false {
		t.Fatalf("resume response = %v", st)
	}
	expectStatus(t, e.do("GET", "/api/pause", "", e.bearer), http.StatusMethodNotAllowed)
}

func TestPrograms(t *testing.T) {
	e := newEnv(t)
	resp := e.do("GET", "/api/programs", "", e.bearer)
	got := decode[programsResponse](t, expectStatus(t, resp, http.StatusOK))
	if len(got.Programs) != 1 || got.Programs[0].Entry != "Telegram" || got.Time == "" {
		t.Fatalf("programs = %+v", got)
	}
	expectStatus(t, e.do("GET", "/api/programs", ""), http.StatusUnauthorized)
	expectStatus(t, e.do("POST", "/api/programs", "{}", e.bearer, jsonBody), http.StatusMethodNotAllowed)

	e.srv.d.Programs = nil
	expectStatus(t, e.do("GET", "/api/programs", "", e.bearer), http.StatusNotImplemented)
	e.srv.d.Programs = func() ([]procinfo.Program, error) { return nil, errors.New("boom") }
	expectStatus(t, e.do("GET", "/api/programs", "", e.bearer), http.StatusInternalServerError)
}
