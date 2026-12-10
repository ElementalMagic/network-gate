package checkconn

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
)

type pathSocket struct {
	io.Closer
	local *net.TCPAddr
}

func (s pathSocket) LocalAddr() net.Addr { return s.local }

func TestRevokePathKeepsUnrelatedEstablishedSockets(t *testing.T) {
	r := &Registry{}
	begin := func(ip netip.Addr) context.Context {
		t.Helper()
		ctx, lease, err := r.Begin(context.Background(), r.Epoch(), io.NopCloser(nil))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(lease.Release)
		if ip.IsValid() && !lease.Attach(pathSocket{io.NopCloser(nil), net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 1))}) {
			t.Fatal("could not attach upstream socket")
		}
		return ctx
	}
	target := netip.MustParseAddr("2001:db8::1")
	affected := begin(target)
	other := begin(netip.MustParseAddr("2001:db8::2"))
	pending := begin(netip.Addr{})
	r.RevokePath(func(ip netip.Addr) bool { return ip == target })
	if affected.Err() == nil || pending.Err() == nil || other.Err() != nil {
		t.Fatalf("affected = %v, pending = %v, unrelated = %v", affected.Err(), pending.Err(), other.Err())
	}
}
