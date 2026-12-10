package policy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/procinfo"
	"netgate/internal/proxy"
)

// fakeProber routes IPv4 through a VPN tunnel and IPv6 through the ISP uplink,
// i.e. a classic IPv6 leak.
type fakeProber struct {
	vpn, isp  egress.Info
	sourceErr error
	via       map[string]egress.Info // local proxy URL → its exit
	proxied   []string               // Proxy calls
}

func (f *fakeProber) Proxy(_ context.Context, proxyURL string) (egress.Info, error) {
	f.proxied = append(f.proxied, proxyURL)
	if info, ok := f.via[proxyURL]; ok {
		return info, nil
	}
	return egress.Info{}, errors.New("proxy unreachable")
}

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
func (f *fakeProber) Source(context.Context) (egress.Info, error) { return f.isp, f.sourceErr }
func (f *fakeProber) SourceCached() (egress.Info, bool)           { return f.isp, f.sourceErr == nil }

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips, ok := r[host]; ok {
		return ips, nil
	}
	return nil, errors.New("no such host")
}

func newEngine(t *testing.T, yaml string) (*Engine, *eventlog.Writer) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "netgate.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	events, err := eventlog.Open(cfg.Resolve(cfg.Log.File), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { events.Close() })
	p := &fakeProber{
		vpn: egress.Info{Interface: "utun4", PublicIP: netip.MustParseAddr("185.1.1.1"), Country: "NL"},
		isp: egress.Info{Interface: "en0", PublicIP: netip.MustParseAddr("95.2.2.2"), Country: "RU"},
	}
	e := New(cfg, p, nil, events, nil)
	e.Resolver = fakeResolver{
		"chatgpt.com":     {netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("104.18.1.1")},
		"v6only.test":     {netip.MustParseAddr("2001:db8::1")},
		"bank.ru":         {netip.MustParseAddr("213.1.1.1")},
		"example.org":     {netip.MustParseAddr("93.184.216.34")},
		"printer.lan":     {netip.MustParseAddr("192.168.1.20")},
		"tracker.example": {netip.MustParseAddr("203.0.113.9")},
	}
	return e, events
}

const testConfig = `
expected_countries: [NL]
rules:
  - name: ai
    match: [chatgpt.com, v6only.test]
  - name: bank
    countries: [RU]
    check: source
    match: [bank.ru]
  - name: ads
    action: block
    match: [203.0.113.0/24]
`

func decide(e *Engine, host string) proxy.Decision {
	return e.Decide(context.Background(), proxy.Request{Proto: "connect", Host: host, Port: 443})
}

func TestVisibleCountryCheck(t *testing.T) {
	e, events := newEngine(t, testConfig)

	// IPv4 goes through the NL tunnel, IPv6 leaks through RU: only IPv4 is allowed.
	d := decide(e, "chatgpt.com")
	if !d.Allow || len(d.Targets) != 1 || d.Targets[0] != netip.MustParseAddr("104.18.1.1") {
		t.Fatalf("chatgpt.com: %+v", d)
	}

	d = decide(e, "v6only.test")
	if d.Allow || !strings.Contains(d.Reason, "visible country RU") {
		t.Fatalf("v6only.test should be blocked: %+v", d)
	}

	recent := events.Recent(0)
	if len(recent) != 2 || recent[0].Verdict != eventlog.VerdictBlock || recent[0].VisibleCountry != "RU" || recent[0].Interface != "en0" {
		t.Fatalf("unexpected events: %+v", recent)
	}
}

func TestSourceCheckAndActions(t *testing.T) {
	e, _ := newEngine(t, testConfig)

	if d := decide(e, "bank.ru"); !d.Allow {
		t.Errorf("bank.ru: source is RU, should pass: %+v", d)
	}
	if d := decide(e, "tracker.example"); d.Allow || !strings.Contains(d.Reason, "rule ads") {
		t.Errorf("tracker.example: should be blocked by IP rule: %+v", d)
	}
	if d := decide(e, "example.org"); !d.Allow {
		t.Errorf("unlisted host with default_action allow should pass: %+v", d)
	}
	if d := decide(e, "nonexistent.test"); d.Allow {
		t.Errorf("unresolvable host cannot be allowed: %+v", d)
	}

	e.prober.(*fakeProber).sourceErr = errors.New("offline")
	if d := decide(e, "bank.ru"); d.Allow || !strings.Contains(d.Reason, "source country unknown") {
		t.Errorf("bank.ru with unknown source should be blocked (fail-closed): %+v", d)
	}
}

func TestDefaultActionCheck(t *testing.T) {
	e, _ := newEngine(t, "expected_countries: [DE]\ndefault_action: check\n")
	if d := decide(e, "example.org"); d.Allow || !strings.Contains(d.Reason, "not in [DE]") {
		t.Errorf("example.org via NL should be blocked when only DE is expected: %+v", d)
	}
	if d := decide(e, "printer.lan"); !d.Allow {
		t.Errorf("LAN destinations bypass the default check: %+v", d)
	}
}

func TestBrowserDoHBlocked(t *testing.T) {
	e, _ := newEngine(t, testConfig)
	chrome := &procinfo.Process{Ref: procinfo.Ref{PID: 7, Name: "chrome.exe"}}
	helper := &procinfo.Process{Ref: procinfo.Ref{PID: 8, Name: "Google Chrome Helper"}}
	curl := &procinfo.Process{Ref: procinfo.Ref{PID: 9, Name: "curl.exe"}}
	flow := func(p *procinfo.Process, dst string) FlowVerdict {
		return e.DecideFlow(context.Background(), Flow{Backend: "windivert", Proto: "tcp", Dst: netip.MustParseAddrPort(dst), Process: p})
	}
	for _, p := range []*procinfo.Process{chrome, helper} {
		if v := flow(p, "1.1.1.1:443"); v.Allow || v.Rule != "browser-doh" {
			t.Errorf("%s → 1.1.1.1:443 should be blocked as DoH: %+v", p.Name, v)
		}
	}
	if v := flow(chrome, "8.8.8.8:53"); !v.Allow {
		t.Errorf("plain DNS must stay allowed: %+v", v)
	}
	if v := flow(curl, "1.1.1.1:443"); !v.Allow {
		t.Errorf("non-browser DoH must stay allowed: %+v", v)
	}
	e.Config().Firewall.AllowBrowserDoH = true
	if v := flow(chrome, "1.1.1.1:443"); !v.Allow {
		t.Errorf("allow_browser_doh must allow it: %+v", v)
	}
}

func TestPause(t *testing.T) {
	e, events := newEngine(t, testConfig)
	changes := make(chan bool, 4)
	e.OnPauseChange(func() { changes <- e.PauseState().Paused })

	if d := decide(e, "v6only.test"); d.Allow {
		t.Fatal("v6only.test must be blocked before the pause")
	}
	e.Pause(50 * time.Millisecond)
	if <-changes != true {
		t.Fatal("pause not announced")
	}
	if st := e.PauseState(); !st.Paused || st.Until.IsZero() {
		t.Fatalf("state = %+v", st)
	}
	n := len(events.Recent(0))
	if d := decide(e, "v6only.test"); !d.Allow || d.Reason != "protection is paused" {
		t.Fatalf("paused engine must allow: %+v", d)
	}
	if d := decide(e, "tracker.example"); !d.Allow {
		t.Fatalf("paused engine must allow block rules too: %+v", d)
	}
	if len(events.Recent(0)) != n {
		t.Error("decisions during a pause must not flood the event log")
	}
	select { // automatic resume
	case p := <-changes:
		if p {
			t.Fatal("expected resume")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pause did not expire")
	}
	if d := decide(e, "v6only.test"); d.Allow {
		t.Fatal("blocking must come back after the pause")
	}

	e.Pause(0) // until resumed by hand
	<-changes
	if st := e.PauseState(); !st.Paused || !st.Until.IsZero() {
		t.Fatalf("indefinite pause state = %+v", st)
	}
	e.Resume()
	if <-changes || e.PauseState().Paused {
		t.Fatal("resume failed")
	}
}

func TestProxyTimezoneGateChecksTheTrafficPath(t *testing.T) {
	e, _ := newEngine(t, testConfig+`
timezone: {mode: apply, gate: true, exit_ip: 192.0.2.1, zone: Europe/Berlin}
`)
	p := e.prober.(*fakeProber)
	p.vpn.PublicIP, p.vpn.Family = netip.MustParseAddr("192.0.2.1"), 4
	p.isp.PublicIP, p.isp.Family, p.isp.Country = netip.MustParseAddr("198.51.100.1"), 6, "NL"
	reason := "waiting for timezone"
	e.TimezoneGate = func(config.TimezoneConfig) string { return reason }
	if d := decide(e, "chatgpt.com"); d.Allow || d.Reason != reason {
		t.Fatalf("closed gate: %+v", d)
	}
	if d := decide(e, "example.org"); !d.Allow {
		t.Fatalf("gate applied to an allow rule: %+v", d)
	}

	reason = ""
	d := decide(e, "chatgpt.com")
	if !d.Allow || len(d.Targets) != 1 || !d.Targets[0].Is4() {
		t.Fatalf("only the configured exit should pass: %+v", d)
	}
	p.vpn.PublicIP = netip.MustParseAddr("192.0.2.2")
	if d := decide(e, "chatgpt.com"); d.Allow || !strings.Contains(d.Reason, "verified exit IP") {
		t.Fatalf("unlisted same-country exit: %+v", d)
	}
}
