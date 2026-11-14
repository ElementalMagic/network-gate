package windivert

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"netgate/internal/packet"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

const selfPID = 4242

type captured struct {
	data []byte
	addr Address
}

// fakeHandle feeds packets to the backend and records what it injects.
type fakeHandle struct {
	in   chan captured
	sent chan captured
}

func newFakeHandle() *fakeHandle {
	return &fakeHandle{in: make(chan captured), sent: make(chan captured, 256)}
}

func (f *fakeHandle) Recv(buf []byte, addr *Address) (int, error) {
	c, ok := <-f.in
	if !ok {
		return 0, ErrShutdown
	}
	*addr = c.addr
	return copy(buf, c.data), nil
}

func (f *fakeHandle) Send(pkt []byte, addr *Address) error {
	f.sent <- captured{bytes.Clone(pkt), *addr}
	return nil
}

func (f *fakeHandle) expectSent(t *testing.T) captured {
	t.Helper()
	select {
	case c := <-f.sent:
		return c
	case <-time.After(2 * time.Second):
		t.Fatal("no packet injected")
		return captured{}
	}
}

func (f *fakeHandle) expectNothing(t *testing.T) {
	t.Helper()
	select {
	case c := <-f.sent:
		t.Fatalf("unexpected injection of %x", c.data)
	case <-time.After(50 * time.Millisecond):
	}
}

// decider is a scriptable policy: each flow waits for a verdict on its channel.
type decider struct {
	mu      sync.Mutex
	flows   []policy.Flow
	called  chan policy.Flow
	verdict chan bool
}

func newDecider() *decider {
	return &decider{called: make(chan policy.Flow, 64), verdict: make(chan bool, 64)}
}

func (d *decider) decide(ctx context.Context, f policy.Flow) policy.FlowVerdict {
	d.mu.Lock()
	d.flows = append(d.flows, f)
	d.mu.Unlock()
	d.called <- f
	select {
	case allow := <-d.verdict:
		return policy.FlowVerdict{Allow: allow}
	case <-ctx.Done():
		return policy.FlowVerdict{Reason: "cancelled"}
	}
}

func (d *decider) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.flows)
}

type harness struct {
	b       *Backend
	h       *fakeHandle
	d       *decider
	cancel  context.CancelFunc
	done    chan error
	stopped bool
}

// start runs a backend whose sockets belong to owners (local endpoint → PID).
func start(t *testing.T, owners map[netip.AddrPort]int) *harness {
	t.Helper()
	return startAt(t, owners, time.Now)
}

// startAt is start with a controllable clock.
func startAt(t *testing.T, owners map[netip.AddrPort]int, now func() time.Time) *harness {
	t.Helper()
	b := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	b.now = now
	d := newDecider()
	b.decide, b.selfPID = d.decide, selfPID
	b.ownerPID = func(proto string, local netip.AddrPort) (int, error) {
		if pid, ok := owners[local]; ok {
			return pid, nil
		}
		return 0, errors.New("no owner")
	}
	b.process = func(pid int) (*procinfo.Process, error) {
		return &procinfo.Process{Ref: procinfo.Ref{PID: pid, Name: "curl.exe"}}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	hs := &harness{b: b, h: newFakeHandle(), d: d, cancel: cancel, done: make(chan error, 1)}
	go func() { hs.done <- b.serve(ctx, hs.h) }()
	t.Cleanup(func() { hs.stop(t) })
	return hs
}

// stop shuts the fake handle down and checks that serve returns.
func (hs *harness) stop(t *testing.T) {
	if hs.stopped {
		return
	}
	hs.stopped = true
	hs.cancel()
	close(hs.h.in)
	select {
	case err := <-hs.done:
		if err != nil {
			t.Errorf("serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("serve did not return after shutdown")
	}
}

func (hs *harness) push(data []byte, outbound bool) Address {
	var a Address
	a.SetOutbound(outbound)
	a.SetInterface(7, 1)
	hs.h.in <- captured{data, a}
	return a
}

func tcpSYN(src, dst netip.AddrPort, seq uint32) []byte {
	ip := ipHeader(src.Addr(), dst.Addr(), packet.ProtoTCP, 20)
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12], tcp[13] = 5<<4, packet.FlagSYN
	return append(ip, tcp...)
}

func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	ip := ipHeader(src.Addr(), dst.Addr(), packet.ProtoUDP, 8+len(payload))
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	return append(append(ip, udp...), payload...)
}

func ipHeader(src, dst netip.Addr, proto uint8, l4len int) []byte {
	if src.Is4() {
		ip := make([]byte, 20)
		ip[0], ip[8], ip[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(ip[2:], uint16(20+l4len))
		copy(ip[12:], src.AsSlice())
		copy(ip[16:], dst.AsSlice())
		return ip
	}
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(ip[4:], uint16(l4len))
	copy(ip[8:], src.AsSlice())
	copy(ip[24:], dst.AsSlice())
	return ip
}

var (
	client  = netip.MustParseAddrPort("192.168.1.10:51234")
	server  = netip.MustParseAddrPort("104.18.32.47:443")
	client6 = netip.MustParseAddrPort("[2001:db8::10]:51235")
	server6 = netip.MustParseAddrPort("[2606:4700::6812:202f]:443")
)

func TestDNSResponseLearnedBeforeReinjection(t *testing.T) {
	hs := start(t, nil)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeSuccess})
	b.EnableCompression()
	name := dnsmessage.MustNewName("chatgpt.com.")
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 300}, dnsmessage.AResource{A: [4]byte{104, 18, 32, 47}})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	pkt := udpPacket(netip.MustParseAddrPort("192.168.1.1:53"), netip.MustParseAddrPort("192.168.1.10:60000"), msg)
	addr := hs.push(pkt, false)

	got := hs.h.expectSent(t)
	// By the time the response is re-injected the name must be known.
	if hosts := hs.b.dns.Hosts(server.Addr()); len(hosts) != 1 || hosts[0] != "chatgpt.com" {
		t.Errorf("DNS map for %s = %v", server.Addr(), hosts)
	}
	if !bytes.Equal(got.data, pkt) || got.addr != addr {
		t.Error("DNS response not re-injected unchanged")
	}
	if n := hs.b.stats.dnsAnswers.Load(); n != 1 {
		t.Errorf("dns_answers = %d", n)
	}
}

func TestLocalAndOwnTrafficSkipDecision(t *testing.T) {
	ownUDP := netip.MustParseAddrPort("192.168.1.10:41000")
	hs := start(t, map[netip.AddrPort]int{client: selfPID, ownUDP: selfPID})
	for _, pkt := range [][]byte{
		tcpSYN(netip.MustParseAddrPort("192.168.1.10:50000"), netip.MustParseAddrPort("192.168.1.1:80"), 1),
		udpPacket(netip.MustParseAddrPort("192.168.1.10:5353"), netip.MustParseAddrPort("224.0.0.251:5353"), nil),
		udpPacket(netip.MustParseAddrPort("192.168.1.10:68"), netip.MustParseAddrPort("255.255.255.255:67"), nil),
		tcpSYN(client, server, 1),                                      // netgate's own probe
		udpPacket(ownUDP, netip.MustParseAddrPort("1.1.1.1:443"), nil), // own UDP flow
		udpPacket(ownUDP, netip.MustParseAddrPort("1.1.1.1:443"), nil), // cached
	} {
		hs.push(pkt, true)
		if got := hs.h.expectSent(t); !bytes.Equal(got.data, pkt) {
			t.Errorf("injected %x, want %x", got.data, pkt)
		}
	}
	if n := hs.d.count(); n != 0 {
		t.Errorf("DecideFlow called %d times", n)
	}
}

func TestTCPAllowed(t *testing.T) {
	hs := start(t, map[netip.AddrPort]int{client6: 1000})
	syn := tcpSYN(client6, server6, 7)
	addr := hs.push(syn, true)
	f := <-hs.d.called
	want := policy.Flow{Backend: "windivert", Proto: "tcp", Src: client6, Dst: server6}
	if f.Backend != want.Backend || f.Proto != want.Proto || f.Src != want.Src || f.Dst != want.Dst {
		t.Errorf("flow = %+v", f)
	}
	if f.Process == nil || f.Process.PID != 1000 {
		t.Errorf("process = %+v, want PID 1000", f.Process)
	}
	hs.push(tcpSYN(client6, server6, 7), true) // retransmit while pending
	hs.h.expectNothing(t)

	hs.d.verdict <- true
	got := hs.h.expectSent(t)
	if !bytes.Equal(got.data, syn) || got.addr != addr {
		t.Error("allowed SYN not re-injected unchanged")
	}
	hs.h.expectNothing(t) // the retransmit was dropped, not queued

	hs.push(syn, true) // remembered verdict
	hs.h.expectSent(t)
	if n := hs.d.count(); n != 1 {
		t.Errorf("DecideFlow called %d times, want 1", n)
	}
	st := hs.b.Status()
	if st.Detail["flows_decided"] != int64(1) || st.Detail["flows_allowed"] != int64(1) {
		t.Errorf("status detail = %v", st.Detail)
	}
}

func TestTCPBlockedGetsReset(t *testing.T) {
	hs := start(t, nil)
	syn := tcpSYN(client, server, 0x12345678)
	hs.push(syn, true)
	if f := <-hs.d.called; f.Process != nil {
		t.Errorf("unknown owner should give a nil process, got %+v", f.Process)
	}
	hs.d.verdict <- false

	for range 2 { // the RST is repeated for a retransmitted SYN
		got := hs.h.expectSent(t)
		p, err := packet.Parse(got.data)
		if err != nil {
			t.Fatal(err)
		}
		if p.Src != server || p.Dst != client || p.TCPFlags != packet.FlagRST|packet.FlagACK {
			t.Errorf("RST %v → %v flags %#x", p.Src, p.Dst, p.TCPFlags)
		}
		if ack := binary.BigEndian.Uint32(got.data[p.HeaderLen+8:]); ack != 0x12345679 {
			t.Errorf("ack = %#x", ack)
		}
		if got.addr.Outbound() || got.addr.IfIdx() != 7 || got.addr.SubIfIdx() != 1 {
			t.Errorf("RST must be injected inbound on the SYN's interface: outbound=%v if=%d.%d",
				got.addr.Outbound(), got.addr.IfIdx(), got.addr.SubIfIdx())
		}
		if !got.addr.IPChecksum() || !got.addr.TCPChecksum() || Checksum(got.data[:20]) != 0 ||
			transportChecksum(p.Src.Addr(), p.Dst.Addr(), packet.ProtoTCP, got.data[20:]) != 0 {
			t.Error("RST checksums invalid or not flagged valid")
		}
		hs.push(syn, true)
	}
	if n := hs.b.stats.blocked.Load(); n != 1 {
		t.Errorf("flows_blocked = %d", n)
	}
}

func TestUDPHeldUntilVerdict(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.1.10:40000")
	hs := start(t, nil)
	for i := range maxHeldUDP + 8 {
		hs.push(udpPacket(src, server, []byte{byte(i)}), true)
	}
	<-hs.d.called
	hs.h.expectNothing(t)
	hs.d.verdict <- true
	for i := range maxHeldUDP {
		got := hs.h.expectSent(t)
		if p, _ := packet.Parse(got.data); p.Payload[0] != byte(i) {
			t.Fatalf("datagram %d re-injected out of order (%d)", i, p.Payload[0])
		}
	}
	hs.h.expectNothing(t)
	if n := hs.b.stats.queueDrops.Load(); n != 8 {
		t.Errorf("queue_drops = %d, want 8", n)
	}
	hs.push(udpPacket(src, server, []byte{1}), true)
	hs.h.expectSent(t)
}

func TestUDPBlockedDropped(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.1.10:40001")
	hs := start(t, nil)
	hs.push(udpPacket(src, server, []byte{1}), true)
	<-hs.d.called
	hs.d.verdict <- false
	hs.push(udpPacket(src, server, []byte{2}), true)
	hs.h.expectNothing(t)
	if n := hs.d.count(); n != 1 {
		t.Errorf("DecideFlow called %d times", n)
	}
}

func TestShutdownReleasesPendingFlows(t *testing.T) {
	hs := start(t, nil)
	syn := tcpSYN(client, server, 1)
	hs.push(syn, true)
	<-hs.d.called
	hs.cancel() // the decider now returns a "block" caused by cancellation

	got := hs.h.expectSent(t)
	if !bytes.Equal(got.data, syn) {
		t.Errorf("pending SYN not released on shutdown: %x", got.data)
	}
	// Still draining: packets pass without a decision.
	other := tcpSYN(netip.MustParseAddrPort("192.168.1.10:51299"), server, 1)
	hs.push(other, true)
	if got := hs.h.expectSent(t); !bytes.Equal(got.data, other) {
		t.Error("packet drained after cancel was not re-injected")
	}
	hs.stop(t)
	if n := hs.b.stats.blocked.Load(); n != 0 {
		t.Errorf("shutdown counted %d blocked flows", n)
	}
}

func TestReceiveError(t *testing.T) {
	b := New(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	b.decide = newDecider().decide
	want := errors.New("device gone")
	if err := b.serve(context.Background(), errHandle{want}); !errors.Is(err, want) {
		t.Errorf("serve = %v, want %v", err, want)
	}
}

type errHandle struct{ err error }

func (h errHandle) Recv([]byte, *Address) (int, error) { return 0, h.err }
func (h errHandle) Send([]byte, *Address) error        { return nil }

func TestRunOutsideWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs the driver")
	}
	b := New(Options{})
	err := b.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Windows-only") {
		t.Fatalf("Run = %v", err)
	}
	if st := b.Status(); st.Name != "windivert" || st.Active || st.Error != err.Error() {
		t.Errorf("status = %+v", st)
	}
}

func TestIsLocal(t *testing.T) {
	for s, want := range map[string]bool{
		"127.0.0.1": true, "10.1.2.3": true, "172.16.0.1": true, "192.168.0.1": true,
		"169.254.1.1": true, "224.0.0.251": true, "239.255.255.250": true, "255.255.255.255": true,
		"0.0.0.0": true, "::1": true, "fe80::1": true, "fd00::1": true, "ff02::fb": true,
		"::ffff:192.168.1.1": true,
		"104.18.32.47":       false, "100.64.0.1": false, "2606:4700::6812:202f": false, "::ffff:8.8.8.8": false,
	} {
		if got := isLocal(netip.MustParseAddr(s)); got != want {
			t.Errorf("isLocal(%s) = %v", s, got)
		}
	}
}

func TestFilterBalanced(t *testing.T) {
	depth := 0
	for _, r := range Filter {
		switch r {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				t.Fatal("unbalanced ')'")
			}
		}
	}
	if depth != 0 {
		t.Fatal("unbalanced '('")
	}
	for _, part := range []string{"outbound and !loopback and (tcp or", "udp.DstPort != 53", "inbound and !loopback and udp and udp.SrcPort == 53"} {
		if !strings.Contains(Filter, part) {
			t.Errorf("filter lacks %q", part)
		}
	}
}

func tcpSeg(src, dst netip.AddrPort, seq, ack uint32, flags uint8, payload string) []byte {
	ip := ipHeader(src.Addr(), dst.Addr(), packet.ProtoTCP, 20+len(payload))
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12], tcp[13] = 5<<4, flags
	return append(append(ip, tcp...), payload...)
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// A connection opened before netgate started is decided on its next packet,
// and an allowed connection is cut with a RST once a re-check blocks it
// (e.g. the VPN switched to a server in another country).
func TestOpenConnectionDecidedAndCutOnRecheck(t *testing.T) {
	clk := &fakeClock{t: t0}
	hs := startAt(t, map[netip.AddrPort]int{client: 1000}, clk.now)

	data := tcpSeg(client, server, 1000, 5000, packet.FlagACK|0x08, "hello")
	hs.push(data, true)
	if f := <-hs.d.called; f.Process == nil || f.Process.PID != 1000 {
		t.Fatalf("mid-connection packet must be decided with its process, got %+v", f)
	}
	hs.d.verdict <- true
	if got := hs.h.expectSent(t); !bytes.Equal(got.data, data) {
		t.Fatal("allowed packet not re-injected unchanged")
	}

	clk.add(recheckEvery + time.Second)
	next := tcpSeg(client, server, 1005, 5000, packet.FlagACK|0x08, "world")
	hs.push(next, true)
	if got := hs.h.expectSent(t); !bytes.Equal(got.data, next) {
		t.Fatal("a packet that triggers a re-check must still pass without delay")
	}
	<-hs.d.called
	hs.d.verdict <- false
	deadline := time.Now().Add(2 * time.Second)
	for hs.b.stats.cut.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := hs.b.stats.cut.Load(); n != 1 {
		t.Fatalf("flows_cut = %d, want 1", n)
	}

	last := tcpSeg(client, server, 1010, 5000, packet.FlagACK|0x08, "again")
	hs.push(last, true)
	got := hs.h.expectSent(t)
	p, err := packet.Parse(got.data)
	if err != nil {
		t.Fatal(err)
	}
	seq := binary.BigEndian.Uint32(got.data[p.HeaderLen+4:])
	ack := binary.BigEndian.Uint32(got.data[p.HeaderLen+8:])
	if p.Src != server || p.Dst != client || p.TCPFlags != packet.FlagRST|packet.FlagACK || seq != 5000 || ack != 1015 || got.addr.Outbound() {
		t.Errorf("want inbound RST seq=5000 ack=1015, got %v→%v flags %#x seq=%d ack=%d outbound=%v",
			p.Src, p.Dst, p.TCPFlags, seq, ack, got.addr.Outbound())
	}
	hs.h.expectNothing(t) // the blocked packet itself is dropped
}
