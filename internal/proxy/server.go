package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"netgate/internal/checkconn"
	"time"
)

const (
	handshakeTimeout   = 30 * time.Second // reading SOCKS handshake / HTTP request headers
	decideTimeout      = 30 * time.Second
	defaultDialTimeout = 10 * time.Second
)

// Server is a proxy that serves HTTP (CONNECT and plain forwarding) and
// SOCKS5 on a single listener, consulting Decider before every upstream dial.
type Server struct {
	Checks      *checkconn.Registry
	Addr        string        // listen address, e.g. "127.0.0.1:8899"
	Decider     Decider       // required
	Logger      *slog.Logger  // nil = slog.Default()
	DialTimeout time.Duration // per-target dial timeout; 0 = 10s
}

// ListenAndServe listens on s.Addr and then calls Serve.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if s.Addr == "" {
		return errors.New("proxy: empty listen address")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve accepts connections on ln until ctx is cancelled. On cancellation it
// closes ln and every active client and upstream connection, waits for the
// handlers to finish and returns nil. ln is always closed on return.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.Decider == nil {
		ln.Close()
		return errors.New("proxy: nil Decider")
	}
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
			// Back off on transient errors such as EMFILE, like net/http does.
			if te, ok := err.(interface{ Temporary() bool }); ok && te.Temporary() {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				s.logger().Debug("accept failed; retrying", "err", err, "backoff", backoff)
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
		release := closeOnCancel(ctx, c)
		wg.Go(func() {
			defer release()
			s.serveConn(ctx, c)
		})
	}
}

func (s *Server) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

func (s *Server) dialTimeout() time.Duration {
	if s.DialTimeout > 0 {
		return s.DialTimeout
	}
	return defaultDialTimeout
}

// serveConn sniffs the protocol from the first byte and dispatches.
func (s *Server) serveConn(ctx context.Context, c net.Conn) {
	h := &session{
		srv:  s,
		ctx:  ctx,
		conn: c,
		br:   bufio.NewReader(c),
		log:  s.logger().With("client", c.RemoteAddr().String()),
	}
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	first, err := h.br.Peek(1)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			h.log.Debug("proxy: read first byte", "err", err)
		}
		return
	}
	switch first[0] {
	case socksVersion:
		h.serveSOCKS5()
	case 0x04:
		h.log.Debug("proxy: SOCKS4 is not supported")
	default:
		h.serveHTTP()
	}
}

// session holds the state of one client connection.
type session struct {
	srv  *Server
	ctx  context.Context // server context
	conn net.Conn
	br   *bufio.Reader // buffered reader over conn; may hold bytes not yet consumed
	log  *slog.Logger
}

func (h *session) decide(proto, host string, port uint16) Decision {
	ctx, cancel := context.WithTimeout(h.ctx, decideTimeout)
	defer cancel()
	epoch := h.srv.Checks.Epoch()
	d := h.srv.Decider.Decide(ctx, Request{
		Proto:  proto,
		Client: h.conn.RemoteAddr().String(),
		Host:   host,
		Port:   port,
	})
	d.epoch = epoch
	return d
}

var errNoTargets = errors.New("no target addresses")

// dial connects to the first reachable target, trying them in order. It never
// resolves names: only the vetted addresses are dialled.
func (h *session) dial(decision Decision, port uint16) (net.Conn, func(), error) {
	if len(decision.Targets) == 0 {
		return nil, nil, errNoTargets
	}
	ctx := h.ctx
	var lease *checkconn.Lease
	if decision.Check {
		var err error
		ctx, lease, err = h.srv.Checks.Begin(ctx, decision.epoch, h.conn)
		if err != nil {
			return nil, nil, err
		}
	}
	d := net.Dialer{Timeout: h.srv.dialTimeout()}
	var errs []error
	for _, ip := range decision.Targets {
		if decision.Control != nil {
			d.Control = func(_, _ string, raw syscall.RawConn) error { return decision.Control(ip, raw) }
		}
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), port).String())
		if err == nil {
			if !lease.Attach(c) {
				lease.Release()
				return nil, nil, ctx.Err()
			}
			closeUp := closeOnCancel(ctx, c)
			return c, func() { closeUp(); lease.Release() }, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	lease.Release()
	return nil, nil, errors.Join(errs...)
}

// tunnel forwards bytes the client already sent (still sitting in the read
// buffer) to up, then relays raw bytes both ways until both sides finish.
func (h *session) tunnel(up net.Conn) {
	h.conn.SetReadDeadline(time.Time{})
	if err := flushBuffered(up, h.br); err != nil {
		h.log.Debug("proxy: forward buffered client data", "err", err)
		return
	}
	relay(h.conn, up)
}

// flushBuffered writes whatever br has buffered to w without reading more.
func flushBuffered(w io.Writer, br *bufio.Reader) error {
	n := br.Buffered()
	if n == 0 {
		return nil
	}
	b, _ := br.Peek(n)
	_, err := w.Write(b)
	br.Discard(n)
	return err
}

// closeOnCancel arranges for c to be closed when ctx is done. The returned
// func closes c right away and drops the hook.
func closeOnCancel(ctx context.Context, c io.Closer) func() {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	return func() {
		stop()
		c.Close()
	}
}
