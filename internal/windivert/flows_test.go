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
	if got := ft.packet(tcpFlow, syn, &a, t0); got != actDecide {
		t.Fatalf("first SYN: %d, want actDecide", got)
	}
	syn[0] = 'X' // the held copy must not alias the receive buffer
	if got := ft.packet(tcpFlow, []byte("retransmit"), &a, t0.Add(time.Second)); got != actDrop {
		t.Errorf("SYN retransmit while pending: %d, want actDrop", got)
	}
	held := ft.settle(tcpFlow, true, t0.Add(2*time.Second))
	if len(held) != 1 || string(held[0].data) != "syn" {
		t.Fatalf("settle returned %d packets (%v), want the first SYN", len(held), held)
	}
	if ft.settle(tcpFlow, false, t0) != nil {
		t.Error("second settle should be a no-op")
	}
	if got := ft.packet(tcpFlow, syn, &a, t0.Add(31*time.Second)); got != actPass {
		t.Errorf("allowed flow within the TTL: %d, want actPass", got)
	}
	if got := ft.packet(tcpFlow, syn, &a, t0.Add(32*time.Second)); got != actDecide {
		t.Errorf("after the 30s verdict TTL: %d, want actDecide", got)
	}

	ft.settle(tcpFlow, false, t0.Add(32*time.Second))
	if got := ft.packet(tcpFlow, syn, &a, t0.Add(40*time.Second)); got != actReset {
		t.Errorf("blocked flow: %d, want actReset", got)
	}
}

func TestFlowTableUDP(t *testing.T) {
	ft := newFlowTable()
	var a Address
	if got := ft.packet(udpFlow, []byte{0}, &a, t0); got != actDecide {
		t.Fatalf("first datagram: %d, want actDecide", got)
	}
	for i := 1; i < maxHeldUDP; i++ {
		if got := ft.packet(udpFlow, []byte{byte(i)}, &a, t0); got != actHeld {
			t.Fatalf("datagram %d: %d, want actHeld", i, got)
		}
	}
	if got := ft.packet(udpFlow, []byte{99}, &a, t0); got != actOverflow {
		t.Errorf("datagram past the limit: %d, want actOverflow", got)
	}
	held := ft.settle(udpFlow, true, t0)
	if len(held) != maxHeldUDP {
		t.Fatalf("held %d datagrams, want %d", len(held), maxHeldUDP)
	}
	for i, h := range held {
		if h.data[0] != byte(i) {
			t.Fatalf("datagram %d out of order: %d", i, h.data[0])
		}
	}
	// Every packet extends the idle timeout.
	for _, at := range []time.Duration{59 * time.Second, 118 * time.Second} {
		if got := ft.packet(udpFlow, nil, &a, t0.Add(at)); got != actPass {
			t.Errorf("active flow at +%s: %d, want actPass", at, got)
		}
	}
	if got := ft.packet(udpFlow, nil, &a, t0.Add(178*time.Second)); got != actDecide {
		t.Errorf("after 60s idle: %d, want actDecide", got)
	}
	ft.settle(udpFlow, false, t0.Add(178*time.Second))
	if got := ft.packet(udpFlow, nil, &a, t0.Add(200*time.Second)); got != actDrop {
		t.Errorf("blocked flow: %d, want actDrop", got)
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
	if ft.forget(tcpFlow) != nil || ft.settle(tcpFlow, true, t0) != nil {
		t.Error("forgotten flow still present")
	}
	ft.settle(udpFlow, true, t0)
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
		if got := ft.packet(k, nil, &a, t0); got != actDecide {
			t.Fatalf("flow %d: %d", i, got)
		}
	}
	if got := ft.packet(tcpFlow, nil, &a, t0); got != actOverflow {
		t.Errorf("table full of pending flows: %d, want actOverflow", got)
	}
}
