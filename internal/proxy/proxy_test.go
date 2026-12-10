package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"netgate/internal/checkconn"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const testTimeout = 5 * time.Second

var loopback = netip.MustParseAddr("127.0.0.1")

// fakeDecider records every request and answers with fn.
type fakeDecider struct {
	mu   sync.Mutex
	reqs []Request
	fn   func(Request) Decision
}

func (f *fakeDecider) Decide(_ context.Context, r Request) Decision {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.mu.Unlock()
	return f.fn(r)
}

func (f *fakeDecider) requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func allowTo(targets ...netip.Addr) *fakeDecider {
	return &fakeDecider{fn: func(Request) Decision {
		return Decision{Allow: true, Targets: targets, Reason: "test allow"}
	}}
}

func blockWith(reason string) *fakeDecider {
	return &fakeDecider{fn: func(Request) Decision { return Decision{Reason: reason} }}
}

// startProxy serves a proxy on a random loopback port. stop cancels the
// server context and returns Serve's result; it also runs on cleanup.
func startProxy(t *testing.T, d Decider) (string, func() error) {
	t.Helper()
	return startProxyWithChecks(t, d, nil)
}

func startProxyWithChecks(t *testing.T, d Decider, checks *checkconn.Registry) (addr string, stop func() error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{Decider: d, Checks: checks, Logger: slog.New(slog.DiscardHandler), DialTimeout: 2 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()
	stop = sync.OnceValue(func() error {
		cancel()
		select {
		case err := <-served:
			return err
		case <-time.After(testTimeout):
			return errors.New("Serve did not return after cancel")
		}
	})
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	return ln.Addr().String(), stop
}

// startEcho runs a TCP echo server on 127.0.0.1 and returns its port.
func startEcho(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return portOf(ln.Addr())
}

func portOf(a net.Addr) uint16 { return uint16(a.(*net.TCPAddr).Port) }

func dialProxy(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(testTimeout))
	t.Cleanup(func() { c.Close() })
	return c.(*net.TCPConn)
}

func mustWrite(t *testing.T, w io.Writer, s string) {
	t.Helper()
	if _, err := io.WriteString(w, s); err != nil {
		t.Fatal(err)
	}
}

func expectRead(t *testing.T, r io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatalf("reading %q: %v", want, err)
	}
	if string(got) != want {
		t.Fatalf("read %q, want %q", got, want)
	}
}

// expectClosed asserts that the peer closed r without sending anything else.
func expectClosed(t *testing.T, r io.Reader) {
	t.Helper()
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("expected clean EOF, got %v", err)
	}
	if len(rest) > 0 {
		t.Fatalf("unexpected trailing data %q", rest)
	}
}

func expectRequests(t *testing.T, d *fakeDecider, want ...Request) {
	t.Helper()
	if got := d.requests(); !slices.Equal(got, want) {
		t.Fatalf("Decider saw %+v\nwant %+v", got, want)
	}
}

func TestConnectAllowedRelays(t *testing.T) {
	echoPort := startEcho(t)
	d := allowTo(loopback)
	addr, _ := startProxy(t, d)
	c := dialProxy(t, addr)

	// "early" arrives together with the request headers and must not be lost.
	target := net.JoinHostPort("example.test", strconv.Itoa(int(echoPort)))
	mustWrite(t, c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\nearly")
	br := bufio.NewReader(c)
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		t.Fatal(err)
	}
	if line != "HTTP/1.1 200 Connection established" {
		t.Fatalf("status line %q", line)
	}
	if _, err := tp.ReadMIMEHeader(); err != nil {
		t.Fatal(err)
	}
	expectRead(t, br, "early")
	mustWrite(t, c, "ping")
	expectRead(t, br, "ping")

	// Half-close propagates: the echo server sees EOF and closes, and so do we.
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, br)

	expectRequests(t, d, Request{Proto: "connect", Client: c.LocalAddr().String(), Host: "example.test", Port: echoPort})
}

func TestConnectBlocked(t *testing.T) {
	const reason = "exit country RU is not allowed"
	d := blockWith(reason)
	addr, _ := startProxy(t, d)
	c := dialProxy(t, addr)

	mustWrite(t, c, "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n")
	raw, err := io.ReadAll(c) // the proxy closes after a block
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("HTTP/1.1 403 Forbidden\r\n")) {
		t.Fatalf("response %q", raw)
	}
	if !bytes.Contains(raw, []byte("\r\nX-NetGate-Reason: "+reason+"\r\n")) {
		t.Errorf("missing X-NetGate-Reason header in %q", raw)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "netgate: blocked: "+reason+"\n" {
		t.Errorf("body %q", body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	if !resp.Close {
		t.Error("expected Connection: close")
	}
	expectRequests(t, d, Request{Proto: "connect", Client: c.LocalAddr().String(), Host: "2001:db8::1", Port: 443})
}

// The proxy must dial only Decision.Targets, in order: the first target has
// nothing listening, the second is the echo server. Host never resolves.
func TestConnectDialsOnlyTargetsInOrder(t *testing.T) {
	echoPort := startEcho(t)
	addr, _ := startProxy(t, allowTo(netip.IPv6Loopback(), loopback))
	c := dialProxy(t, addr)

	target := net.JoinHostPort("unresolvable.invalid", strconv.Itoa(int(echoPort)))
	mustWrite(t, c, "CONNECT "+target+" HTTP/1.1\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	mustWrite(t, c, "via-target")
	expectRead(t, br, "via-target")
}

func TestConnectNoTargetsIsBadGateway(t *testing.T) {
	addr, _ := startProxy(t, allowTo())
	c := dialProxy(t, addr)

	mustWrite(t, c, "CONNECT example.test:443 HTTP/1.1\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if r := resp.Header.Get("X-NetGate-Reason"); !strings.Contains(r, "no target addresses") {
		t.Errorf("reason %q", r)
	}
}

// socksGreet performs the method negotiation offering only "no auth".
func socksGreet(t *testing.T, c net.Conn, r io.Reader) {
	t.Helper()
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	expectRead(t, r, "\x05\x00")
}

func socksRequest(cmd, atyp byte, addr []byte, port uint16) []byte {
	b := append([]byte{5, cmd, 0, atyp}, addr...)
	return binary.BigEndian.AppendUint16(b, port)
}

func socksDomain(name string) []byte { return append([]byte{byte(len(name))}, name...) }

func readSocksReply(t *testing.T, r io.Reader) (byte, netip.AddrPort) {
	t.Helper()
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		t.Fatal(err)
	}
	if hdr[0] != 5 {
		t.Fatalf("reply version %#x", hdr[0])
	}
	var addr []byte
	switch hdr[3] {
	case 1:
		addr = make([]byte, 4)
	case 4:
		addr = make([]byte, 16)
	default:
		t.Fatalf("reply ATYP %#x", hdr[3])
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(r, addr); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(r, port); err != nil {
		t.Fatal(err)
	}
	a, _ := netip.AddrFromSlice(addr)
	return hdr[1], netip.AddrPortFrom(a, binary.BigEndian.Uint16(port))
}

func TestSOCKS5Allowed(t *testing.T) {
	echoPort := startEcho(t)
	tests := []struct {
		name     string
		atyp     byte
		addr     []byte
		wantHost string
	}{
		{"domain", 3, socksDomain("example.test"), "example.test"},
		{"ipv4", 1, []byte{192, 0, 2, 7}, "192.0.2.7"},
		{"ipv6", 4, netip.MustParseAddr("2001:db8::7").AsSlice(), "2001:db8::7"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := allowTo(loopback)
			addr, _ := startProxy(t, d)
			c := dialProxy(t, addr)
			br := bufio.NewReader(c)

			socksGreet(t, c, br)
			// Optimistic data sent right behind the request must be forwarded.
			req := append(socksRequest(1, tt.atyp, tt.addr, echoPort), "early"...)
			if _, err := c.Write(req); err != nil {
				t.Fatal(err)
			}
			rep, bnd := readSocksReply(t, br)
			if rep != 0x00 {
				t.Fatalf("reply code %#x", rep)
			}
			if bnd.Addr() != loopback || bnd.Port() == 0 {
				t.Errorf("BND %v, want 127.0.0.1:<nonzero>", bnd)
			}
			expectRead(t, br, "early")
			mustWrite(t, c, "ping")
			expectRead(t, br, "ping")

			expectRequests(t, d, Request{Proto: "socks5", Client: c.LocalAddr().String(), Host: tt.wantHost, Port: echoPort})
		})
	}
}

func TestSOCKS5Blocked(t *testing.T) {
	d := blockWith("nope")
	addr, _ := startProxy(t, d)
	c := dialProxy(t, addr)
	br := bufio.NewReader(c)

	socksGreet(t, c, br)
	if _, err := c.Write(socksRequest(1, 3, socksDomain("blocked.test"), 443)); err != nil {
		t.Fatal(err)
	}
	if rep, _ := readSocksReply(t, br); rep != 0x02 {
		t.Fatalf("reply code %#x, want 0x02", rep)
	}
	expectClosed(t, br)
	expectRequests(t, d, Request{Proto: "socks5", Client: c.LocalAddr().String(), Host: "blocked.test", Port: 443})
}

func TestSOCKS5Errors(t *testing.T) {
	// A port with nothing listening, for "connection refused".
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := portOf(ln.Addr())
	ln.Close()

	t.Run("no acceptable method", func(t *testing.T) {
		d := allowTo(loopback)
		addr, _ := startProxy(t, d)
		c := dialProxy(t, addr)
		mustWrite(t, c, "\x05\x01\x02") // username/password only
		expectRead(t, c, "\x05\xff")
		expectClosed(t, c)
		expectRequests(t, d)
	})

	cases := []struct {
		name     string
		decider  *fakeDecider
		cmd      byte
		port     uint16
		wantCode byte
	}{
		{"unsupported command", allowTo(loopback), 2 /* BIND */, 80, 0x07},
		{"connection refused", allowTo(loopback), 1, closedPort, 0x05},
		{"no targets", allowTo(), 1, 80, 0x04},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := startProxy(t, tc.decider)
			c := dialProxy(t, addr)
			br := bufio.NewReader(c)
			socksGreet(t, c, br)
			if _, err := c.Write(socksRequest(tc.cmd, 3, socksDomain("example.test"), tc.port)); err != nil {
				t.Fatal(err)
			}
			if rep, _ := readSocksReply(t, br); rep != tc.wantCode {
				t.Fatalf("reply code %#x, want %#x", rep, tc.wantCode)
			}
			expectClosed(t, br)
		})
	}
}

func TestSOCKS4Closed(t *testing.T) {
	d := allowTo(loopback)
	addr, _ := startProxy(t, d)
	c := dialProxy(t, addr)
	mustWrite(t, c, "\x04\x01\x00\x50\x7f\x00\x00\x01\x00")
	expectClosed(t, c)
	expectRequests(t, d)
}

func proxyClient(proxyAddr string) *http.Client {
	return &http.Client{
		Timeout:   testTimeout,
		Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: proxyAddr})},
	}
}

func TestHTTPForward(t *testing.T) {
	type seen struct {
		uri, host, proxyConn, custom, body string
		close                              bool
	}
	seenc := make(chan seen, 10)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seenc <- seen{r.RequestURI, r.Host, r.Header.Get("Proxy-Connection"), r.Header.Get("X-Custom"), string(body), r.Close}
		io.WriteString(w, "hello "+string(body))
	}))
	defer upstream.Close()
	upPort := portOf(upstream.Listener.Addr())

	d := allowTo(loopback)
	addr, _ := startProxy(t, d)
	client := proxyClient(addr)
	defer client.CloseIdleConnections()
	base := fmt.Sprintf("http://example.test:%d", upPort)

	var reused []bool
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(i httptrace.GotConnInfo) { reused = append(reused, i.Reused) },
	})
	do := func(method, path, body string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Connection", "keep-alive")
		req.Header.Set("X-Custom", "kept")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, b)
		}
		return string(b)
	}

	if got := do(http.MethodGet, "/path?q=1", ""); got != "hello " {
		t.Fatalf("GET body %q", got)
	}
	want := seen{uri: "/path?q=1", host: fmt.Sprintf("example.test:%d", upPort), custom: "kept", close: true}
	if s := <-seenc; s != want {
		t.Fatalf("upstream saw %+v\nwant %+v", s, want)
	}

	if got := do(http.MethodPost, "/submit", "data"); got != "hello data" {
		t.Fatalf("POST body %q", got)
	}
	want.uri, want.body = "/submit", "data"
	if s := <-seenc; s != want {
		t.Fatalf("upstream saw %+v\nwant %+v", s, want)
	}

	if !slices.Equal(reused, []bool{false, true}) {
		t.Errorf("client connection reuse %v, want [false true]", reused)
	}
	r := Request{Proto: "http", Client: d.requests()[0].Client, Host: "example.test", Port: upPort}
	expectRequests(t, d, r, r)
}

// The client withholds the body until it sees "100 Continue", which the proxy
// must relay while the request is still being written upstream.
func TestHTTPExpectContinue(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		io.WriteString(w, "got "+string(body))
	}))
	defer upstream.Close()

	addr, _ := startProxy(t, allowTo(loopback))
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		ExpectContinueTimeout: time.Minute, // never give up waiting within the test
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: testTimeout, Transport: tr}

	var got100 bool
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		Got100Continue: func() { got100 = true },
	})
	target := fmt.Sprintf("http://example.test:%d/upload", portOf(upstream.Listener.Addr()))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader("payload"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Expect", "100-continue")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "got payload" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	if !got100 {
		t.Error("client never saw 100 Continue")
	}
}

func TestHTTPBlocked(t *testing.T) {
	const reason = "watched host, exit country unknown"
	d := blockWith(reason)
	addr, _ := startProxy(t, d)
	client := proxyClient(addr)
	defer client.CloseIdleConnections()

	for range 2 {
		resp, err := client.Get("http://blocked.test/x")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if got := resp.Header.Get("X-NetGate-Reason"); got != reason {
			t.Errorf("X-NetGate-Reason %q", got)
		}
		if string(body) != "netgate: blocked: "+reason+"\n" {
			t.Errorf("body %q", body)
		}
	}
	reqs := d.requests()
	if len(reqs) != 2 || reqs[0] != reqs[1] || reqs[0].Proto != "http" || reqs[0].Host != "blocked.test" || reqs[0].Port != 80 {
		t.Fatalf("Decider saw %+v", reqs)
	}
}

func TestHTTPOriginFormRejected(t *testing.T) {
	d := allowTo(loopback)
	addr, _ := startProxy(t, d)
	client := &http.Client{Timeout: testTimeout, Transport: &http.Transport{}} // no proxy
	defer client.CloseIdleConnections()

	resp, err := client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest || string(body) != "netgate: this is a proxy\n" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	expectRequests(t, d)
}

func TestHTTPUpgrade(t *testing.T) {
	type seen struct{ uri, upgrade, conn, proxyConn string }
	seenc := make(chan seen, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenc <- seen{r.RequestURI, r.Header.Get("Upgrade"), r.Header.Get("Connection"), r.Header.Get("Proxy-Connection")}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		io.Copy(conn, rw.Reader)
	}))
	defer upstream.Close()
	upPort := portOf(upstream.Listener.Addr())

	addr, _ := startProxy(t, allowTo(loopback))
	c := dialProxy(t, addr)
	host := fmt.Sprintf("example.test:%d", upPort)
	mustWrite(t, c, "GET http://"+host+"/ws HTTP/1.1\r\nHost: "+host+
		"\r\nConnection: Upgrade\r\nUpgrade: echo\r\nProxy-Connection: keep-alive\r\n\r\nearly")

	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != "echo" {
		t.Fatalf("got %d, Upgrade %q", resp.StatusCode, resp.Header.Get("Upgrade"))
	}
	if s, want := <-seenc, (seen{"/ws", "echo", "Upgrade", ""}); s != want {
		t.Fatalf("upstream saw %+v\nwant %+v", s, want)
	}
	expectRead(t, br, "early")
	mustWrite(t, c, "ping")
	expectRead(t, br, "ping")
}

func TestShutdownClosesEverything(t *testing.T) {
	echoPort := startEcho(t)
	addr, stop := startProxy(t, allowTo(loopback))

	tunnel := dialProxy(t, addr)
	mustWrite(t, tunnel, fmt.Sprintf("CONNECT example.test:%d HTTP/1.1\r\n\r\n", echoPort))
	br := bufio.NewReader(tunnel)
	if _, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, tunnel, "ping")
	expectRead(t, br, "ping")
	idle := dialProxy(t, addr) // handler is blocked waiting for the first byte

	if err := stop(); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	for name, r := range map[string]io.Reader{"tunnel": br, "idle": idle} {
		_, err := r.Read(make([]byte, 1))
		var ne net.Error
		if err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("%s connection: read returned %v, want closed", name, err)
		}
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Error("listener still accepting after shutdown")
	}
}

func TestListenAndServeReturnsNilOnCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	srv := &Server{Addr: "127.0.0.1:0", Decider: allowTo(), Logger: slog.New(slog.DiscardHandler)}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testTimeout):
		t.Fatal("ListenAndServe did not return")
	}
}

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		in       string
		def      uint16
		wantHost string
		wantPort uint16
		wantErr  bool
	}{
		{"example.com:443", 0, "example.com", 443, false},
		{"[::1]:8080", 0, "::1", 8080, false},
		{"[2001:db8::1]", 80, "2001:db8::1", 80, false},
		{"example.com", 80, "example.com", 80, false},
		{"127.0.0.1:81", 80, "127.0.0.1", 81, false},
		{"example.com", 0, "", 0, true},
		{"example.com:0", 0, "", 0, true},
		{"example.com:70000", 0, "", 0, true},
		{":443", 0, "", 0, true},
		{"::1", 80, "", 0, true},
	}
	for _, tt := range tests {
		host, port, err := splitHostPort(tt.in, tt.def)
		if (err != nil) != tt.wantErr || host != tt.wantHost || port != tt.wantPort {
			t.Errorf("splitHostPort(%q, %d) = %q, %d, %v", tt.in, tt.def, host, port, err)
		}
	}
}

func TestProxyRevokesCheckTunnels(t *testing.T) {
	checks := &checkconn.Registry{}
	echo := startEcho(t)
	d := &fakeDecider{fn: func(r Request) Decision {
		return Decision{Allow: true, Check: r.Host == "protected.test", Targets: []netip.Addr{loopback}}
	}}
	addr, _ := startProxyWithChecks(t, d, checks)
	open := func(host string) (*net.TCPConn, *bufio.Reader) {
		c := dialProxy(t, addr)
		target := net.JoinHostPort(host, strconv.Itoa(int(echo)))
		mustWrite(t, c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\nhello")
		br := bufio.NewReader(c)
		expectRead(t, br, "HTTP/1.1 200 Connection established\r\n\r\nhello")
		return c, br
	}
	_, protected := open("protected.test")
	ordinary, br := open("ordinary.test")
	checks.PowerChange(true)
	if _, err := protected.ReadByte(); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("checked tunnel still open: %v", err)
	}
	mustWrite(t, ordinary, "still open")
	expectRead(t, br, "still open")
}

func TestProxyRejectsDecisionRevokedBeforeDial(t *testing.T) {
	checks := &checkconn.Registry{}
	echo := startEcho(t)
	started, finish := make(chan struct{}), make(chan struct{})
	d := &fakeDecider{fn: func(Request) Decision {
		close(started)
		<-finish
		return Decision{Allow: true, Check: true, Targets: []netip.Addr{loopback}}
	}}
	addr, _ := startProxyWithChecks(t, d, checks)
	c := dialProxy(t, addr)
	target := net.JoinHostPort("protected.test", strconv.Itoa(int(echo)))
	mustWrite(t, c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n")
	select {
	case <-started:
	case <-time.After(testTimeout):
		close(finish)
		t.Fatal("decision did not start")
	}
	checks.PowerChange(true)
	checks.PowerChange(false)
	close(finish)
	expectRead(t, c, "HTTP/1.1 502 Bad Gateway")
}
