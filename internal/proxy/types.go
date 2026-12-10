// Package proxy implements a local HTTP (CONNECT + plain) and SOCKS5 proxy
// that asks a Decider whether each outgoing connection may proceed.
package proxy

import (
	"context"
	"net/netip"
	"syscall"
)

// Request describes one outgoing connection attempt seen by the proxy.
type Request struct {
	Proto  string // "http" (plain HTTP forward), "connect" (HTTP CONNECT) or "socks5"
	Client string // client remote address, e.g. "127.0.0.1:53422"
	Host   string // domain name or IP literal as requested by the client (no brackets, no port)
	Port   uint16
}

// Decision is the Decider's verdict.
type Decision struct {
	Allow   bool
	Check   bool
	Control func(netip.Addr, syscall.RawConn) error
	epoch   uint64
	// Targets are the vetted destination addresses to dial, in order, when
	// Allow is true. The proxy must dial only these (never re-resolve Host),
	// trying the next one if a dial fails.
	Targets []netip.Addr
	// Reason is a short human-readable explanation, used in block responses.
	Reason string
}

// Decider decides whether an outgoing connection may proceed. It is called
// once per connection (CONNECT / SOCKS5) or once per request (plain HTTP).
type Decider interface {
	Decide(ctx context.Context, r Request) Decision
}
