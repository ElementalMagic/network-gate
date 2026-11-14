package windivert

import (
	"net/netip"
	"testing"
	"time"

	"netgate/internal/packet"
)

var (
	t0      = time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	tcpFlow = flowKey{packet.ProtoTCP, netip.MustParseAddrPort("192.168.1.10:51234"), netip.MustParseAddrPort("104.18.32.47:443")}
	udpFlow = flowKey{packet.ProtoUDP, netip.MustParseAddrPort("192.168.1.10:40000"), netip.MustParseAddrPort("104.18.32.47:443")}
)

func TestFlowTableTCP(t *testing.T) {
	ft := newFlowTable()
	var a Address
	syn := []byte("syn")
	if got := ft.packet(tcpFlow, syn, &a, t0); got.act != actDecide {
		t.Fatalf("first packet: %d, want actDecide", got.act)
	}
	syn[0] = 'X' // the held copy must not alias the receive buffer
	if got := ft.packet(tcpFlow, []byte("retransmit"), &a, t0.Add(time.Second)); got.act != actDrop {
		t.Errorf("packet while pending: %d, want actDrop", got.act)
	}
	held := ft.settle(tcpFlow, true, 1000, t0.Add(2*time.Second))
	if len(held) != 1 || string(held[0].data) != "syn" {
		t.Fatalf("settle returned %d packets (%v), want the first one", len(held), held)
	}
	if ft.settle(tcpFlow, false, 0, t0) != nil {
		t.Error("second settle should be a no-op")
	}
	if got := ft.packet(tcpFlow, nil, &a, t0.Add(5*time.Second)); got.act != actPass || got.recheck {
		t.Errorf("allowed flow before the re-check: %+v, want pass without re-check", got)
	}
	// Due for a re-check: the packet still passes, exactly one re-check is requested.
	got := ft.packet(tcpFlow, nil, &a, t0.Add(13*time.Second))
	if got.act != actPass || !got.recheck || got.pid != 1000 {
		t.Errorf("due flow: %+v, want pass + re-check for pid 1000", got)
	}
	if got := ft.packet(tcpFlow, nil, &a, t0.Add(14*time.Second)); got.recheck {
		t.Error("a second re-check was requested while one is in flight")
	}
	if !ft.rechecked(tcpFlow, false, t0.Add(14*time.Second)) {
		t.Error("allowed → blocked must be reported")
	}
	if got := ft.packet(tcpFlow, nil, &a, t0.Add(15*time.Second)); got.act != actReset {
		t.Errorf("flow blocked by a re-check: %d, want actReset", got.act)
	}
	// Idle flows are forgotten and decided afresh.
	if got := ft.packet(tcpFlow, nil, &a, t0.Add(15*time.Second+idleTTL)); got.act != actDecide {
		t.Errorf("after %s idle: %d, want actDecide", idleTTL, got.act)
	}
}

func TestFlowTableUDP(t *testing.T) {
	ft := newFlowTable()
	var a Address
	if got := ft.packet(udpFlow, []byte{0}, &a, t0); got.act != actDecide {
		t.Fatalf("first datagram: %d, want actDecide", got.act)
	}
	for i := 1; i < maxHeldUDP; i++ {
		if got := ft.packet(udpFlow, []byte{byte(i)}, &a, t0); got.act != actHeld {
			t.Fatalf("datagram %d: %d, want actHeld", i, got.act)
		}
	}
	if got := ft.packet(udpFlow, []byte{99}, &a, t0); got.act != actOverflow {
		t.Errorf("datagram past the limit: %d, want actOverflow", got.act)
	}
	held := ft.settle(udpFlow, true, 0, t0)
	if len(held) != maxHeldUDP {
		t.Fatalf("held %d datagrams, want %d", len(held), maxHeldUDP)
	}
	for i, h := range held {
		if h.data[0] != byte(i) {
			t.Fatalf("datagram %d out of order: %d", i, h.data[0])
		}
	}
	if got := ft.packet(udpFlow, nil, &a, t0.Add(time.Second)); got.act != actPass {
		t.Errorf("allowed flow: %d, want actPass", got.act)
	}
	ft.packet(udpFlow, nil, &a, t0.Add(11*time.Second)) // requests a re-check
	if ft.rechecked(udpFlow, true, t0.Add(11*time.Second)) {
		t.Error("allowed → allowed is not a change")
	}
	ft.packet(udpFlow, nil, &a, t0.Add(22*time.Second))
	ft.rechecked(udpFlow, false, t0.Add(22*time.Second))
	if got := ft.packet(udpFlow, nil, &a, t0.Add(23*time.Second)); got.act != actDrop {
		t.Errorf("blocked UDP flow: %d, want actDrop", got.act)
	}
	// A blocked flow is re-checked too and comes back when the country is right again.
	if got := ft.packet(udpFlow, nil, &a, t0.Add(33*time.Second)); !got.recheck {
		t.Error("blocked flow must be re-checked")
	}
	ft.rechecked(udpFlow, true, t0.Add(33*time.Second))
	if got := ft.packet(udpFlow, nil, &a, t0.Add(34*time.Second)); got.act != actPass {
		t.Errorf("re-allowed flow: %d, want actPass", got.act)
	}
}

func TestFlowTableForgetAndGC(t *testing.T) {
	ft := newFlowTable()
	var a Address
	ft.packet(tcpFlow, []byte("syn"), &a, t0)
	ft.packet(udpFlow, []byte("dgram"), &a, t0)
	if held := ft.forget(tcpFlow); len(held) != 1 {
		t.Errorf("forget returned %d packets, want 1", len(held))
	}
	if ft.forget(tcpFlow) != nil || ft.settle(tcpFlow, true, 0, t0) != nil {
		t.Error("forgotten flow still present")
	}
	ft.settle(udpFlow, true, 0, t0)
	ft.packet(tcpFlow, []byte("syn"), &a, t0) // pending: never collected
	ft.gc(t0.Add(time.Hour))
	if n := ft.len(); n != 1 {
		t.Errorf("after gc: %d flows, want only the pending one", n)
	}
	if ft.forget(udpFlow) != nil {
		t.Error("forget must ignore decided flows")
	}
}

func TestFlowTableLimit(t *testing.T) {
	ft := newFlowTable()
	var a Address
	src := netip.MustParseAddr("192.168.1.10")
	for i := range maxFlows {
		k := flowKey{packet.ProtoUDP, netip.AddrPortFrom(src, uint16(i)), netip.AddrPortFrom(src, uint16(i>>16)+1)}
		if got := ft.packet(k, nil, &a, t0); got.act != actDecide {
			t.Fatalf("flow %d: %d", i, got.act)
		}
	}
	if got := ft.packet(tcpFlow, nil, &a, t0); got.act != actOverflow {
		t.Errorf("table full of pending flows: %d, want actOverflow", got.act)
	}
}
