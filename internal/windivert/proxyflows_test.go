package windivert

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"netgate/internal/packet"
	"netgate/internal/procinfo"
)

func TestParseProxyRequest(t *testing.T) {
	socks5Greeting := []byte{5, 1, 0}
	socks5Domain := append([]byte{5, 1, 0, 3, 11}, append([]byte("chatgpt.com"), 1, 187)...)
	tests := []struct {
		name  string
		in    []byte
		want  proxyReq
		state parseStatus
	}{
		{"CONNECT", []byte("CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n"),
			proxyReq{"connect", "chatgpt.com", 443}, parseDone},
		{"CONNECT IPv6", []byte("CONNECT [2606:4700::1]:443 HTTP/1.1\r\n"), proxyReq{"connect", "2606:4700::1", 443}, parseDone},
		{"CONNECT line only so far", []byte("CONNECT chatgpt.com:443 HTTP/1.1\n"), proxyReq{"connect", "chatgpt.com", 443}, parseDone},
		{"CONNECT incomplete", []byte("CONNECT chatgpt.com:4"), proxyReq{}, parseMore},
		{"method only", []byte("CONN"), proxyReq{}, parseMore},
		{"absolute GET", []byte("GET http://example.com/path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
			proxyReq{"http", "example.com", 80}, parseDone},
		{"absolute GET with port", []byte("POST http://example.com:8080/ HTTP/1.1\r\n"), proxyReq{"http", "example.com", 8080}, parseDone},
		{"origin-form GET is for the proxy itself", []byte("GET /pac.js HTTP/1.1\r\n"), proxyReq{}, parseNotProxy},
		{"CONNECT without port", []byte("CONNECT chatgpt.com HTTP/1.1\r\n"), proxyReq{}, parseNotProxy},
		{"not HTTP", []byte("Hello there\r\n"), proxyReq{}, parseNotProxy},
		{"lower-case junk", []byte("abc"), proxyReq{}, parseNotProxy},
		{"empty host (fuzz)", []byte("A http://]  HTTP/\n"), proxyReq{}, parseNotProxy},
		{"TLS", []byte{0x16, 3, 1, 2, 0, 1}, proxyReq{}, parseNotProxy},
		{"SOCKS5 greeting only", socks5Greeting, proxyReq{}, parseMore},
		{"SOCKS5 greeting partial", []byte{5, 2, 0}, proxyReq{}, parseMore},
		{"SOCKS5 domain", append(append([]byte{}, socks5Greeting...), socks5Domain...), proxyReq{"socks5", "chatgpt.com", 443}, parseDone},
		{"SOCKS5 IPv4", append([]byte{5, 1, 0}, 5, 1, 0, 1, 104, 18, 32, 47, 1, 187), proxyReq{"socks5", "104.18.32.47", 443}, parseDone},
		{"SOCKS5 IPv6", append([]byte{5, 1, 0, 5, 1, 0, 4}, append(netip.MustParseAddr("2606:4700::1").AsSlice(), 0, 80)...),
			proxyReq{"socks5", "2606:4700::1", 80}, parseDone},
		{"SOCKS5 with password", append([]byte{5, 2, 0, 2, 1, 1, 'u', 2, 'p', 'w'}, socks5Domain...), proxyReq{"socks5", "chatgpt.com", 443}, parseDone},
		{"SOCKS5 password only so far", []byte{5, 1, 2, 1, 1, 'u', 2, 'p', 'w'}, proxyReq{}, parseMore},
		{"SOCKS5 request partial", append([]byte{5, 1, 0}, socks5Domain[:8]...), proxyReq{}, parseMore},
		{"SOCKS5 UDP ASSOCIATE", []byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0}, proxyReq{}, parseNotProxy},
		{"SOCKS4", append([]byte{4, 1, 1, 187, 104, 18, 32, 47}, "user\x00"...), proxyReq{"socks4", "104.18.32.47", 443}, parseDone},
		{"SOCKS4a", append([]byte{4, 1, 1, 187, 0, 0, 0, 1}, "\x00chatgpt.com\x00"...), proxyReq{"socks4", "chatgpt.com", 443}, parseDone},
		{"SOCKS4a partial", append([]byte{4, 1, 1, 187, 0, 0, 0, 1}, "\x00chat"...), proxyReq{}, parseMore},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, st := parseProxyRequest(tt.in)
			if st != tt.state || got != tt.want {
				t.Fatalf("parseProxyRequest = %+v, %v; want %+v, %v", got, st, tt.want, tt.state)
			}
		})
	}
}

func TestProxyFilter(t *testing.T) {
	got := proxyFilter([]uint16{10808, 10809})
	want := "outbound and loopback and tcp and (tcp.DstPort == 10808 or tcp.DstPort == 10809)"
	if got != want {
		t.Fatalf("proxyFilter = %q", got)
	}
	ports := proxyPorts([]netip.AddrPort{
		netip.MustParseAddrPort("127.0.0.1:10809"), netip.MustParseAddrPort("[::1]:10809"),
		netip.MustParseAddrPort("127.0.0.1:10808"), netip.MustParseAddrPort("127.0.0.1:8899"),
	}, func(a netip.AddrPort) bool { return a.Port() == 8899 })
	if len(ports) != 2 || ports[0] != 10808 || ports[1] != 10809 {
		t.Fatalf("proxyPorts = %v", ports)
	}
}

var (
	browser   = netip.MustParseAddrPort("127.0.0.1:52000")
	httpProxy = netip.MustParseAddrPort("127.0.0.1:10809")
	socksPx   = netip.MustParseAddrPort("127.0.0.1:10808")
)

type proxyHarness struct {
	*harness
	s       *proxySession
	lenient atomic.Bool
}

// startProxy serves a local-proxy handle for ports 10808 and 10809.
func startProxy(t *testing.T, owners map[netip.AddrPort]int, now func() time.Time) *proxyHarness {
	t.Helper()
	return startProxyTable(t, owners, now, nil)
}

// startProxyTable is startProxy continuing with an existing table (nil: new),
// as when the handle is replaced.
func startProxyTable(t *testing.T, owners map[netip.AddrPort]int, now func() time.Time, table *proxyTable) *proxyHarness {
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
		return &procinfo.Process{Ref: procinfo.Ref{PID: pid, Name: "chrome.exe"}}, nil
	}
	if table != nil {
		b.proxyTable = table
	}
	ctx, cancel := context.WithCancel(context.Background())
	hs := &harness{b: b, h: newFakeHandle(), d: d, cancel: cancel, done: make(chan error, 1)}
	ph := &proxyHarness{harness: hs, s: newProxySession(hs.h, []uint16{10808, 10809}, b.proxyTable)}
	b.lenient = ph.lenient.Load
	go func() { hs.done <- b.serveProxy(ctx, ph.s) }()
	t.Cleanup(func() { hs.stop(t) })
	return ph
}

// pushLoop feeds an outbound loopback packet.
func (hs *proxyHarness) pushLoop(data []byte) {
	var a Address
	a.SetOutbound(true)
	a.SetLoopback(true)
	a.SetInterface(1, 0)
	hs.h.in <- captured{data, a}
}

func (hs *proxyHarness) expectPassed(t *testing.T, want []byte) {
	t.Helper()
	got := hs.h.expectSent(t)
	if !bytes.Equal(got.data, want) {
		t.Fatalf("injected %q, want %q unchanged", got.data, want)
	}
}

// expectResetBoth checks the two RSTs that answer a dropped packet
// (seq, ack, payload length n) from browser to proxy.
func (hs *proxyHarness) expectResetBoth(t *testing.T, proxy netip.AddrPort, seq, ack uint32, n int) {
	t.Helper()
	for i, want := range []struct {
		src, dst netip.AddrPort
		seq, ack uint32
	}{
		{browser, proxy, seq, ack},             // the proxy forgets the connection
		{proxy, browser, ack, seq + uint32(n)}, // the program sees "connection reset"
	} {
		got := hs.h.expectSent(t)
		p, err := packet.Parse(got.data)
		if err != nil {
			t.Fatal(err)
		}
		gs := binary.BigEndian.Uint32(got.data[p.HeaderLen+4:])
		ga := binary.BigEndian.Uint32(got.data[p.HeaderLen+8:])
		if p.Src != want.src || p.Dst != want.dst || p.TCPFlags != packet.FlagRST|packet.FlagACK || gs != want.seq || ga != want.ack {
			t.Fatalf("RST %d: %v→%v flags %#x seq %d ack %d; want %v→%v seq %d ack %d",
				i, p.Src, p.Dst, p.TCPFlags, gs, ga, want.src, want.dst, want.seq, want.ack)
		}
		if !got.addr.Outbound() || !got.addr.Loopback() || !got.addr.TCPChecksum() {
			t.Fatalf("RST %d must be injected as an outbound loopback packet with checksums", i)
		}
		if Checksum(got.data[:20]) != 0 {
			t.Fatalf("RST %d: bad IP checksum", i)
		}
	}
}

const psh = 0x08

func TestProxyConnectAllowed(t *testing.T) {
	hs := startProxy(t, map[netip.AddrPort]int{browser: 4000}, time.Now)
	syn := tcpSYN(browser, httpProxy, 999)
	hs.pushLoop(syn)
	hs.expectPassed(t, syn)

	req := tcpSeg(browser, httpProxy, 1000, 7000, packet.FlagACK|psh, "CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
	hs.pushLoop(req)
	f := <-hs.d.called
	if f.Via != "http://127.0.0.1:10809" || f.Host != "chatgpt.com" || f.Port != 443 || f.ProxyProto != "connect" ||
		f.Src != browser || f.Dst != httpProxy || f.Process == nil || f.Process.PID != 4000 {
		t.Fatalf("flow = %+v", f)
	}
	hs.h.expectNothing(t) // held while deciding
	hs.d.verdict <- true
	hs.expectPassed(t, req)

	tls := tcpSeg(browser, httpProxy, 1000+uint32(len(req)-40), 7039, packet.FlagACK|psh, "\x16\x03\x01tls")
	hs.pushLoop(tls)
	hs.expectPassed(t, tls)
	if hs.d.count() != 1 || hs.b.stats.proxyDecided.Load() != 1 {
		t.Fatalf("decisions = %d", hs.d.count())
	}
}

func TestProxyConnectBlocked(t *testing.T) {
	hs := startProxy(t, map[netip.AddrPort]int{browser: 4000}, time.Now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	const line = "CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n"
	req := tcpSeg(browser, httpProxy, 1000, 7000, packet.FlagACK|psh, line)
	hs.pushLoop(req)
	<-hs.d.called
	hs.d.verdict <- false
	hs.expectResetBoth(t, httpProxy, 1000, 7000, len(line))
	hs.h.expectNothing(t) // the request never reaches the proxy

	// The program retransmits: still reset, never decided again.
	hs.pushLoop(req)
	hs.expectResetBoth(t, httpProxy, 1000, 7000, len(line))
	if hs.d.count() != 1 || hs.b.stats.proxyBlocked.Load() != 1 {
		t.Fatalf("decisions = %d, blocked = %d", hs.d.count(), hs.b.stats.proxyBlocked.Load())
	}
}

func TestProxySOCKS5(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	hs.pushLoop(tcpSYN(browser, socksPx, 99))
	hs.h.expectSent(t)
	greet := tcpSeg(browser, socksPx, 100, 1, packet.FlagACK|psh, "\x05\x01\x00")
	hs.pushLoop(greet)
	hs.expectPassed(t, greet) // the proxy must answer the greeting first
	conn := tcpSeg(browser, socksPx, 103, 3, packet.FlagACK|psh, "\x05\x01\x00\x03\x0bchatgpt.com\x01\xbb")
	hs.pushLoop(conn)
	f := <-hs.d.called
	if f.Via != "socks5://127.0.0.1:10808" || f.Host != "chatgpt.com" || f.Port != 443 || f.ProxyProto != "socks5" || f.Process != nil {
		t.Fatalf("flow = %+v", f)
	}
	hs.d.verdict <- true
	hs.expectPassed(t, conn)
}

// The request line may span segments; retransmissions are not counted twice.
func TestProxyRequestAcrossSegments(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	first := tcpSeg(browser, httpProxy, 1000, 1, packet.FlagACK, "CONNECT chatgpt.com:4")
	hs.pushLoop(first)
	hs.expectPassed(t, first)
	hs.pushLoop(first) // retransmission
	hs.expectPassed(t, first)
	gap := tcpSeg(browser, httpProxy, 1030, 1, packet.FlagACK, "Host: x\r\n")
	hs.pushLoop(gap) // out of order: an earlier segment is missing
	hs.h.expectNothing(t)
	rest := tcpSeg(browser, httpProxy, 1021, 1, packet.FlagACK|psh, "43 HTTP/1.1\r\n\r\n")
	hs.pushLoop(rest)
	if f := <-hs.d.called; f.Host != "chatgpt.com" || f.Port != 443 {
		t.Fatalf("flow = %+v", f)
	}
	hs.d.verdict <- true
	hs.expectPassed(t, rest)
}

func TestProxyOwnAndForeignProtocolsPass(t *testing.T) {
	own := netip.MustParseAddrPort("127.0.0.1:52001")
	hs := startProxy(t, map[netip.AddrPort]int{own: selfPID}, time.Now)
	for _, pkt := range [][]byte{
		tcpSYN(own, httpProxy, 1), // netgate probing the proxy's exit
		tcpSeg(own, httpProxy, 2, 1, packet.FlagACK|psh, "CONNECT www.cloudflare.com:443 HTTP/1.1\r\n\r\n"),
		tcpSYN(browser, httpProxy, 1), // a protocol netgate does not parse
		tcpSeg(browser, httpProxy, 2, 1, packet.FlagACK|psh, "\x16\x03\x01hello"),
		tcpSeg(browser, httpProxy, 11, 1, packet.FlagACK|psh, "CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n"),
		tcpSeg(browser, netip.MustParseAddrPort("127.0.0.1:3000"), 1, 1, packet.FlagACK|psh, "\x16\x03"), // another port
	} {
		hs.pushLoop(pkt)
		hs.expectPassed(t, pkt)
	}
	if n := hs.d.count(); n != 0 {
		t.Fatalf("decided %d flows", n)
	}
}

// A connection that was open before netgate watched the port carries data
// whose destination cannot be known: it is reset so the program reconnects
// through a connection that is checked — unless protection is paused.
func TestProxyPreexistingConnection(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	mid := tcpSeg(browser, httpProxy, 5000, 9000, packet.FlagACK|psh, "\x17\x03\x03encrypted")
	hs.pushLoop(mid)
	hs.expectResetBoth(t, httpProxy, 5000, 9000, len("\x17\x03\x03encrypted"))
	if n := hs.b.stats.proxyReset.Load(); n != 1 {
		t.Fatalf("proxied_reset = %d", n)
	}
	// Even a bare ACK: a download over such a connection would otherwise
	// stream unchecked. Its closing FIN passes.
	ack := tcpSeg(browser, httpProxy, 5000, 9000, packet.FlagACK, "")
	hs.pushLoop(ack)
	hs.expectResetBoth(t, httpProxy, 5000, 9000, 0)
	fin := tcpSeg(browser, httpProxy, 5000, 9000, packet.FlagACK|packet.FlagFIN, "")
	hs.pushLoop(fin)
	hs.expectPassed(t, fin)

	hs.lenient.Store(true)
	hs.pushLoop(mid)
	hs.expectPassed(t, mid)

	// A request without the handshake seen is still followed.
	req := tcpSeg(netip.MustParseAddrPort("127.0.0.1:52002"), httpProxy, 1, 1, packet.FlagACK|psh, "CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n")
	hs.pushLoop(req)
	if f := <-hs.d.called; f.Host != "chatgpt.com" {
		t.Fatalf("flow = %+v", f)
	}
	hs.d.verdict <- true
	hs.expectPassed(t, req)
}

func TestProxyRecheckCuts(t *testing.T) {
	clk := &fakeClock{t: t0}
	hs := startProxy(t, nil, clk.now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	const line = "CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n"
	req := tcpSeg(browser, httpProxy, 1000, 7000, packet.FlagACK|psh, line)
	hs.pushLoop(req)
	<-hs.d.called
	hs.d.verdict <- true
	hs.expectPassed(t, req)

	clk.add(recheckEvery + time.Second)
	next := tcpSeg(browser, httpProxy, 1000+uint32(len(line)), 7039, packet.FlagACK|psh, "tls")
	hs.pushLoop(next)
	hs.expectPassed(t, next) // no added latency
	if f := <-hs.d.called; f.Host != "chatgpt.com" || f.Via != "http://127.0.0.1:10809" {
		t.Fatalf("re-check flow = %+v", f)
	}
	hs.d.verdict <- false // the VPN moved to another country
	deadline := time.Now().Add(2 * time.Second)
	for hs.b.stats.cut.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := hs.b.stats.cut.Load(); n != 1 {
		t.Fatalf("flows_cut = %d", n)
	}
	last := tcpSeg(browser, httpProxy, 1000+uint32(len(line))+3, 7100, packet.FlagACK|psh, "more")
	hs.pushLoop(last)
	hs.expectResetBoth(t, httpProxy, 1000+uint32(len(line))+3, 7100, 4)
}

// Stopping the handle never strands a held request.
func TestProxyShutdownReleasesHeld(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	req := tcpSeg(browser, httpProxy, 1, 1, packet.FlagACK|psh, "CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n")
	hs.pushLoop(req)
	<-hs.d.called
	hs.stop(t) // cancels the decision
	hs.expectPassed(t, req)
}
