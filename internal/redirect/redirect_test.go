package redirect

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"netgate/internal/checkconn"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

const testLo, testHi = 47000, 47099

// needSourcePorts skips tests whose upstream dials bind source ports in
// [testLo, testHi]: Windows reserves port ranges (Hyper-V, WinNAT) and
// refuses such binds. The relay itself only runs on macOS.
func needSourcePorts(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the relay runs on macOS only; Windows may reserve the test source ports")
	}
}

type fakeDecider struct {
	allow    atomic.Bool
	check    bool
	decided  atomic.Int32
	recheck  atomic.Int32
	mu       sync.Mutex
	lastFlow policy.Flow
}

func (d *fakeDecider) DecideFlow(_ context.Context, f policy.Flow) policy.FlowVerdict {
	d.decided.Add(1)
	d.mu.Lock()
	d.lastFlow = f
	d.mu.Unlock()
	return policy.FlowVerdict{Allow: d.allow.Load(), Reason: "test", Check: d.check}
}

func (d *fakeDecider) RecheckFlow(_ context.Context, f policy.Flow, _ bool) policy.FlowVerdict {
	d.recheck.Add(1)
	return policy.FlowVerdict{Allow: d.allow.Load(), Reason: "test recheck"}
}

// echo is an upstream that echoes and reports each connection's peer.
type echo struct {
	ln    net.Listener
	peers chan netip.AddrPort
}

func newEcho(t *testing.T) *echo {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &echo{ln: ln, peers: make(chan netip.AddrPort, 16)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			e.peers <- netip.MustParseAddrPort(c.RemoteAddr().String())
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return e
}

func (e *echo) addr() netip.AddrPort { return netip.MustParseAddrPort(e.ln.Addr().String()) }

type env struct {
	srv    *Server
	ln     net.Listener
	cancel context.CancelFunc
	served chan error
	dec    *fakeDecider
}

func start(t *testing.T, lookup func(netip.AddrPort) (Origin, error), allow bool) *env {
	t.Helper()
	return startWith(t, lookup, allow, true)
}

func startWith(t *testing.T, lookup func(netip.AddrPort) (Origin, error), allow, loopbackOK bool) *env {
	t.Helper()
	return startWithChecks(t, lookup, allow, loopbackOK, nil)
}

func startWithChecks(t *testing.T, lookup func(netip.AddrPort) (Origin, error), allow, loopbackOK bool, checks *checkconn.Registry) *env {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dec := &fakeDecider{check: checks != nil}
	dec.allow.Store(allow)
	srv := &Server{Decider: dec, Checks: checks, Lookup: lookup, PortLo: testLo, PortHi: testHi, DialTimeout: 2 * time.Second,
		Logger: slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug})), allowLoopback: loopbackOK}
	ctx, cancel := context.WithCancel(context.Background())
	e := &env{srv: srv, ln: ln, cancel: cancel, served: make(chan error, 1), dec: dec}
	go func() { e.served <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-e.served:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return after cancel")
		}
	})
	return e
}

func (e *env) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", e.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func to(dst netip.AddrPort) func(netip.AddrPort) (Origin, error) {
	return func(netip.AddrPort) (Origin, error) {
		return Origin{Dst: dst, Process: &procinfo.Process{Ref: procinfo.Ref{PID: 42, Name: "curl"}}}, nil
	}
}

func roundTrip(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo = %q, want %q", buf, msg)
	}
}

// expectRefused: the server drops the connection. On loopback its RST can
// arrive before connect returns, so a failed dial counts too.
func (e *env) expectRefused(t *testing.T) {
	t.Helper()
	c, err := net.Dial("tcp", e.ln.Addr().String())
	if err != nil {
		return
	}
	defer c.Close()
	expectClosed(t, c, 2*time.Second)
}

// expectClosed: the next read fails (EOF or reset) within d.
func expectClosed(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(d))
	_, err := c.Read(make([]byte, 64))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("connection still open: %v", err)
	}
}

func TestRelayAllowed(t *testing.T) {
	needSourcePorts(t)
	up := newEcho(t)
	e := start(t, to(up.addr()), true)
	c := e.dial(t)
	roundTrip(t, c, "hello")
	roundTrip(t, c, "again")

	peer := <-up.peers
	if p := peer.Port(); p < testLo || p > testHi {
		t.Errorf("upstream source port %d outside %d-%d", p, testLo, testHi)
	}
	if peer.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("upstream source address %s, want the client's 127.0.0.1", peer.Addr())
	}
	e.dec.mu.Lock()
	f := e.dec.lastFlow
	e.dec.mu.Unlock()
	if f.Backend != "redirect" || f.Proto != "tcp" || f.Dst != up.addr() || f.Src.String() != c.LocalAddr().String() || f.Process == nil || f.Process.Name != "curl" {
		t.Errorf("flow = %+v", f)
	}
	// Half-close: the upstream still answers after the client stops writing.
	c.(*net.TCPConn).CloseWrite()
	expectClosed(t, c, 3*time.Second)
	if st := e.srv.Status(); !st.Active || st.Name != "redirect" || st.Detail["connections"].(int64) != 1 {
		t.Errorf("status = %+v", st)
	}
}

func TestRelayBlocked(t *testing.T) {
	up := newEcho(t)
	e := start(t, to(up.addr()), false)
	e.expectRefused(t)
	select {
	case p := <-up.peers:
		t.Fatalf("upstream got a connection from %s although blocked", p)
	case <-time.After(200 * time.Millisecond):
	}
	if e.srv.Status().Detail["blocked"].(int64) != 1 {
		t.Errorf("blocked counter: %+v", e.srv.Status().Detail)
	}
}

func TestRecheckCuts(t *testing.T) {
	needSourcePorts(t)
	old := recheckEvery
	recheckEvery = 50 * time.Millisecond
	t.Cleanup(func() { recheckEvery = old })

	up := newEcho(t)
	e := start(t, to(up.addr()), true)
	c := e.dial(t)
	roundTrip(t, c, "before")
	e.dec.allow.Store(false)
	expectClosed(t, c, 2*time.Second)
	if e.dec.recheck.Load() == 0 || e.srv.Status().Detail["cut"].(int64) != 1 {
		t.Errorf("rechecks %d, status %+v", e.dec.recheck.Load(), e.srv.Status().Detail)
	}
}

func TestLoopGuard(t *testing.T) {
	// Even where loopback upstreams are allowed, the listener itself is not.
	var self atomic.Pointer[netip.AddrPort]
	e := start(t, func(netip.AddrPort) (Origin, error) { return Origin{Dst: *self.Load()}, nil }, true)
	a := netip.MustParseAddrPort(e.ln.Addr().String())
	self.Store(&a)
	e.expectRefused(t)

	// localhost, unspecified addresses and port 0 are refused before deciding.
	for _, dst := range []string{"127.0.0.1:443", "[::1]:443", "0.0.0.0:443", "203.0.113.1:0"} {
		e2 := startWith(t, to(netip.MustParseAddrPort(dst)), true, false)
		e2.expectRefused(t)
		if n := e2.dec.decided.Load(); n != 0 {
			t.Errorf("%s: decided %d times, want 0", dst, n)
		}
	}
	if n := e.dec.decided.Load(); n != 0 {
		t.Errorf("loop: decided %d times, want 0", n)
	}
}

func TestLookupFailure(t *testing.T) {
	e := start(t, func(netip.AddrPort) (Origin, error) { return Origin{}, errors.New("no socket") }, true)
	e.expectRefused(t)
	if e.srv.Status().Detail["failed"].(int64) != 1 {
		t.Errorf("failed counter: %+v", e.srv.Status().Detail)
	}
}

func TestCancelClosesEverything(t *testing.T) {
	needSourcePorts(t)
	up := newEcho(t)
	e := start(t, to(up.addr()), true)
	c := e.dial(t)
	roundTrip(t, c, "open")
	e.cancel()
	select {
	case err := <-e.served:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
		e.served <- nil // for the cleanup
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return")
	}
	expectClosed(t, c, 2*time.Second)
	if e.srv.Status().Active {
		t.Error("still active after Serve returned")
	}
}

func TestPortsRotate(t *testing.T) {
	needSourcePorts(t)
	up := newEcho(t)
	e := start(t, to(up.addr()), true)
	seen := map[uint16]bool{}
	for range 5 {
		c := e.dial(t)
		roundTrip(t, c, "x")
		seen[(<-up.peers).Port()] = true
		c.Close()
	}
	if len(seen) < 5 {
		t.Errorf("source ports reused while free: %v", seen)
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) { w.t.Log(string(p)); return len(p), nil }

// A destination that is one of this machine's own addresses (a VPN tunnel's
// 198.18.0.1, the Wi-Fi address) is refused before deciding.
func TestLocalAddressRefused(t *testing.T) {
	var local netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, ad := range addrs {
		if ipn, ok := ad.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && !ip.Unmap().IsLoopback() && !ip.IsLinkLocalUnicast() {
				local = ip.Unmap()
				break
			}
		}
	}
	if !local.IsValid() {
		t.Skip("no non-loopback interface address")
	}
	if !isLocalAddr(local) || isLocalAddr(netip.MustParseAddr("203.0.113.1")) {
		t.Fatalf("isLocalAddr(%s) wrong", local)
	}
	e := start(t, to(netip.AddrPortFrom(local, 443)), true)
	e.expectRefused(t)
	if n := e.dec.decided.Load(); n != 0 {
		t.Errorf("%s: decided %d times, want 0", local, n)
	}
}

func TestRelayClosesCheckTunnelWhenGateCloses(t *testing.T) {
	needSourcePorts(t)
	up := newEcho(t)
	checks := &checkconn.Registry{}
	e := startWithChecks(t, to(up.addr()), true, true, checks)
	c := e.dial(t)
	roundTrip(t, c, "before")
	checks.Revoke()
	expectClosed(t, c, 2*time.Second)
}
