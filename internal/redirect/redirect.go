// Package redirect is the receiving end of netgate's transparent redirect
// on macOS. pf sends user programs' TCP connections to this listener instead
// of their destination. Since pf does not know which program sent a packet,
// this is how rules limited to apps are enforced without a proxy or a jail.
// For every connection the server finds the original destination and the
// program (from the kernel's socket table), asks the policy engine and, if
// allowed, connects to the destination itself and relays the bytes.
package redirect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"netgate/internal/backend"
	"netgate/internal/checkconn"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

// Source ports of upstream connections. pf exempts root sockets with these
// ports from netgate's address filter: the relay already applied the full
// rule list, including the app rules pf cannot see.
const (
	DefaultPortLo = 40000
	DefaultPortHi = 41999
)

const (
	decideTimeout      = 30 * time.Second
	defaultDialTimeout = 10 * time.Second
	maxPortTries       = 64
	warnEvery          = time.Minute
)

// recheckEvery is how often an open connection's verdict is re-evaluated;
// a connection whose verdict turns to block is cut.
var recheckEvery = 10 * time.Second

// Decider is the part of *policy.Engine the server needs.
type Decider interface {
	DecideFlow(ctx context.Context, f policy.Flow) policy.FlowVerdict
	RecheckFlow(ctx context.Context, f policy.Flow, wasAllowed bool) policy.FlowVerdict
}

// Origin is where a redirected connection was going and who opened it.
type Origin struct {
	Dst     netip.AddrPort
	Process *procinfo.Process // nil if unknown
}

type Server struct {
	Decider Decider // required
	Checks  *checkconn.Registry
	// Lookup finds the origin of a connection from the peer address netgate
	// sees. nil = procinfo.RedirectOrigin + procinfo.ByPID.
	Lookup         func(client netip.AddrPort) (Origin, error)
	PortLo, PortHi uint16        // upstream source ports; 0 = DefaultPortLo..DefaultPortHi
	DialTimeout    time.Duration // 0 = 10s
	Logger         *slog.Logger  // nil = slog.Default()

	mu        sync.Mutex
	listeners []string
	lastWarn  time.Time

	allowLoopback bool // tests: upstreams on 127.0.0.1

	next                              atomic.Uint32
	conns, open, blocked, cut, failed atomic.Int64
}

// Serve accepts redirected connections on ln until ctx is cancelled, then
// closes ln and every connection, waits for the handlers and returns nil.
// It may run on several listeners at once (IPv4 and IPv6).
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.Decider == nil {
		ln.Close()
		return errors.New("redirect: nil Decider")
	}
	self, _ := addrPortOf(ln.Addr())
	name := ln.Addr().String()
	s.mu.Lock()
	s.listeners = append(s.listeners, name)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if i := slices.Index(s.listeners, name); i >= 0 {
			s.listeners = slices.Delete(s.listeners, i, i+1)
		}
		s.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(ctx)
	context.AfterFunc(ctx, func() { ln.Close() })
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if te, ok := err.(interface{ Temporary() bool }); ok && te.Temporary() {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return nil
				}
				continue
			}
			return err
		}
		backoff = 0
		tc, ok := c.(*net.TCPConn)
		if !ok {
			c.Close()
			continue
		}
		stop := context.AfterFunc(ctx, func() { tc.Close() })
		wg.Go(func() {
			defer stop()
			s.handle(ctx, tc, self)
		})
	}
}

func (s *Server) handle(ctx context.Context, c *net.TCPConn, self netip.AddrPort) {
	s.conns.Add(1)
	client, ok := addrPortOf(c.RemoteAddr())
	if !ok {
		reset(c)
		return
	}
	s.log().Debug("redirect: accepted", "client", client)
	o, err := s.lookup(client)
	if err != nil {
		s.warn("redirect: cannot find where a connection was going", "client", client, "err", err)
		s.failed.Add(1)
		reset(c)
		return
	}
	dst := netip.AddrPortFrom(o.Dst.Addr().Unmap().WithZone(""), o.Dst.Port())
	// Never dial this machine: a local destination crosses lo0, where the
	// connection could be redirected straight back here.
	if !dst.Addr().IsValid() || dst.Addr().IsUnspecified() || (dst.Addr().IsLoopback() && !s.allowLoopback) ||
		dst.Port() == 0 || dst == self || isLocalAddr(dst.Addr()) {
		s.log().Debug("redirect: refusing a connection to this machine", "client", client, "dst", dst)
		s.failed.Add(1)
		reset(c)
		return
	}
	flow := policy.Flow{Backend: "redirect", Proto: "tcp", Src: client, Dst: dst, Process: o.Process}
	epoch := s.Checks.Epoch()
	dctx, cancel := context.WithTimeout(ctx, decideTimeout)
	v := s.Decider.DecideFlow(dctx, flow)
	cancel()
	if !v.Allow || ctx.Err() != nil {
		s.blocked.Add(1)
		s.log().Debug("redirect: blocked", "client", client, "dst", dst, "reason", v.Reason)
		reset(c)
		return
	}
	var lease *checkconn.Lease
	if v.Check {
		ctx, lease, err = s.Checks.Begin(ctx, epoch, c)
		if err != nil {
			s.blocked.Add(1)
			reset(c)
			return
		}
		defer lease.Release()
	}
	up, err := s.dial(ctx, client.Addr(), dst, v.Control)
	if err != nil {
		s.failed.Add(1)
		s.log().Debug("redirect: upstream dial failed", "dst", dst, "err", err)
		reset(c)
		return
	}
	if !lease.Attach(up) {
		return
	}
	stop := context.AfterFunc(ctx, func() { up.Close() })
	defer stop()

	s.open.Add(1)
	defer s.open.Add(-1)
	every := recheckEvery
	done := make(chan struct{})
	rechecked := make(chan struct{})
	go func() {
		defer close(rechecked)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
			}
			rctx, cancel := context.WithTimeout(ctx, decideTimeout)
			v := s.Decider.RecheckFlow(rctx, flow, true)
			cancel()
			if !v.Allow && ctx.Err() == nil {
				s.cut.Add(1)
				s.log().Debug("redirect: verdict changed, cutting the connection", "dst", dst, "reason", v.Reason)
				reset(c)
				reset(up)
				return
			}
		}
	}()
	relay(c, up)
	close(done)
	<-rechecked
}

func (s *Server) lookup(client netip.AddrPort) (Origin, error) {
	if s.Lookup != nil {
		return s.Lookup(client)
	}
	dst, pid, err := procinfo.RedirectOrigin(client)
	if err != nil {
		return Origin{}, err
	}
	p, err := procinfo.ByPID(pid)
	if err != nil {
		p = &procinfo.Process{Ref: procinfo.Ref{PID: pid}}
	}
	return Origin{Dst: dst, Process: p}, nil
}

// dial connects to dst from src (the address of the app's own socket, so the
// connection leaves through the interface the app chose) and a source port
// in the exempt range, trying further ports while they are taken.
func (s *Server) dial(ctx context.Context, src netip.Addr, dst netip.AddrPort, checked func(netip.Addr, syscall.RawConn) error) (*net.TCPConn, error) {
	lo, hi := s.ports()
	n := uint32(hi-lo) + 1
	control := bindControl(src)
	if checked != nil {
		reuse := control
		control = func(network, address string, raw syscall.RawConn) error {
			if reuse != nil {
				if err := reuse(network, address, raw); err != nil {
					return err
				}
			}
			return checked(dst.Addr(), raw)
		}
	}
	timeout := s.DialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	var lastErr error
	for range min(int(n), maxPortTries) {
		port := lo + uint16(s.next.Add(1)%n)
		d := net.Dialer{
			Timeout:   timeout,
			LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, port)),
			Control:   control,
		}
		c, err := d.DialContext(ctx, "tcp", dst.String())
		if err == nil {
			return c.(*net.TCPConn), nil
		}
		lastErr = err
		if ctx.Err() != nil || !(errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EADDRNOTAVAIL)) {
			break
		}
	}
	return nil, lastErr
}

func (s *Server) ports() (lo, hi uint16) {
	lo, hi = s.PortLo, s.PortHi
	if lo == 0 || hi < lo {
		lo, hi = DefaultPortLo, DefaultPortHi
	}
	return lo, hi
}

// Status reports the listeners and counters for the web UI.
func (s *Server) Status() backend.Status {
	s.mu.Lock()
	ls := slices.Clone(s.listeners)
	s.mu.Unlock()
	lo, hi := s.ports()
	return backend.Status{
		Name:   "redirect",
		Active: len(ls) > 0,
		Detail: map[string]any{
			"listen":       ls,
			"source_ports": fmt.Sprintf("%d-%d", lo, hi),
			"connections":  s.conns.Load(),
			"open":         s.open.Load(),
			"blocked":      s.blocked.Load(),
			"cut":          s.cut.Load(),
			"failed":       s.failed.Load(),
		},
	}
}

func (s *Server) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// warn logs at Warn at most once a minute, at Debug otherwise.
func (s *Server) warn(msg string, args ...any) {
	s.mu.Lock()
	now := time.Now()
	loud := now.Sub(s.lastWarn) >= warnEvery
	if loud {
		s.lastWarn = now
	}
	s.mu.Unlock()
	if loud {
		s.log().Warn(msg, args...)
	} else {
		s.log().Debug(msg, args...)
	}
}

var localAddrs struct {
	sync.Mutex
	at  time.Time
	set map[netip.Addr]bool
}

// isLocalAddr reports whether a belongs to one of this machine's interfaces
// (loopback excluded: that is checked separately). The address list is
// refreshed at most every 5 seconds.
func isLocalAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() {
		return false
	}
	l := &localAddrs
	l.Lock()
	defer l.Unlock()
	if l.set == nil || time.Since(l.at) > 5*time.Second {
		l.set = map[netip.Addr]bool{}
		l.at = time.Now()
		addrs, _ := net.InterfaceAddrs()
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					l.set[ip.Unmap()] = true
				}
			}
		}
	}
	return l.set[a]
}

func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := ta.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
}

// reset closes c with a RST, so the program sees "connection reset" at once.
func reset(c *net.TCPConn) {
	c.SetLinger(0)
	c.Close()
}

type closeWriter interface{ CloseWrite() error }

// relay copies bytes both ways until both directions are done, propagating
// half-closes, then closes both connections.
func relay(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipe(a, b)
	}()
	pipe(b, a)
	<-done
	a.Close()
	b.Close()
}

func pipe(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if cw, ok := dst.(closeWriter); ok && err == nil && cw.CloseWrite() == nil {
		return
	}
	dst.Close()
	src.Close()
}
