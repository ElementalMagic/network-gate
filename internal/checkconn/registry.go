// Package checkconn tracks sockets opened under a check rule.
package checkconn

import (
	"context"
	"errors"
	"io"
	"sync"
)

type Registry struct {
	Reason   func() string
	mu       sync.Mutex
	epoch    uint64
	sleeping bool
	active   map[*Lease]struct{}
}

type Lease struct {
	reg              *Registry
	ctx              context.Context
	cancel           context.CancelFunc
	client, upstream io.Closer
}

func (r *Registry) Epoch() uint64 {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.epoch
}

// Revoke cancels dials and closes both sides of established connections.
func (r *Registry) Revoke() { r.revoke(nil) }

func (r *Registry) PowerChange(asleep bool) { r.revoke(&asleep) }

func (r *Registry) revoke(asleep *bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.epoch++
	if asleep != nil {
		r.sleeping = *asleep
	}
	for lease := range r.active {
		lease.cancel()
		abort(lease.client)
		if lease.upstream != nil {
			abort(lease.upstream)
		}
	}
	clear(r.active)
}

// Begin rejects a decision made before a revocation and checks the current
// gate immediately before the dial. Closing the gate also cancels that dial.
func (r *Registry) Begin(ctx context.Context, epoch uint64, client io.Closer) (context.Context, *Lease, error) {
	if r == nil {
		return ctx, nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sleeping || epoch != r.epoch || ctx.Err() != nil {
		return ctx, nil, errors.New("check permissions were revoked")
	}
	if r.Reason != nil {
		if reason := r.Reason(); reason != "" {
			return ctx, nil, errors.New(reason)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	lease := &Lease{reg: r, ctx: ctx, cancel: cancel, client: client}
	if r.active == nil {
		r.active = make(map[*Lease]struct{})
	}
	r.active[lease] = struct{}{}
	return ctx, lease, nil
}

func (l *Lease) Attach(up io.Closer) bool {
	if l == nil {
		return true
	}
	l.reg.mu.Lock()
	defer l.reg.mu.Unlock()
	if l.ctx.Err() != nil {
		abort(up)
		return false
	}
	l.upstream = up
	return true
}

func (l *Lease) Release() {
	if l == nil {
		return
	}
	l.reg.mu.Lock()
	defer l.reg.mu.Unlock()
	delete(l.reg.active, l)
	l.cancel()
}

// Drop queued TCP data when revoking an otherwise live socket.
func abort(c io.Closer) {
	if tcp, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Close()
}
