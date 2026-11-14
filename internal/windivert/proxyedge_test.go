package windivert

import (
	"testing"
	"time"

	"netgate/internal/packet"
)

const connectLine = "CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n"

// A request riding on a FIN is still checked.
func TestProxyRequestWithFIN(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	req := tcpSeg(browser, httpProxy, 1000, 1, packet.FlagACK|packet.FlagFIN|psh, connectLine)
	hs.pushLoop(req)
	if f := <-hs.d.called; f.Host != "chatgpt.com" {
		t.Fatalf("flow = %+v", f)
	}
	hs.d.verdict <- false
	hs.expectResetBoth(t, httpProxy, 1000, 1, len(connectLine)+1) // FIN counts as one
}

// TCP Fast Open: the request on the SYN is held and decided.
func TestProxyRequestOnSYN(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	syn := tcpSeg(browser, httpProxy, 999, 0, packet.FlagSYN, connectLine)
	hs.pushLoop(syn)
	if f := <-hs.d.called; f.Host != "chatgpt.com" {
		t.Fatalf("flow = %+v", f)
	}
	hs.d.verdict <- true
	hs.expectPassed(t, syn)
	next := tcpSeg(browser, httpProxy, 1000+uint32(len(connectLine)), 1, packet.FlagACK|psh, "tls")
	hs.pushLoop(next)
	hs.expectPassed(t, next)
}

// Plain HTTP: every request on a shared proxy connection is decided.
func TestProxyPlainHTTPEachRequest(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	first := tcpSeg(browser, httpProxy, 1000, 1, packet.FlagACK|psh, "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
	hs.pushLoop(first)
	if f := <-hs.d.called; f.Host != "example.org" || f.Port != 80 || f.ProxyProto != "http" {
		t.Fatalf("first = %+v", f)
	}
	hs.d.verdict <- true
	hs.expectPassed(t, first)

	same := tcpSeg(browser, httpProxy, 2000, 1, packet.FlagACK|psh, "GET http://example.org/b HTTP/1.1\r\n\r\n")
	hs.pushLoop(same) // same site: no new decision
	hs.expectPassed(t, same)

	other := tcpSeg(browser, httpProxy, 3000, 1, packet.FlagACK|psh, "GET http://chatgpt.com/ HTTP/1.1\r\n\r\n")
	hs.pushLoop(other)
	if f := <-hs.d.called; f.Host != "chatgpt.com" {
		t.Fatalf("second = %+v", f)
	}
	hs.d.verdict <- false
	hs.expectResetBoth(t, httpProxy, 3000, 1, len("GET http://chatgpt.com/ HTTP/1.1\r\n\r\n"))
}

// A SYN on the tuple of a pending request does not replace it; a stale
// verdict never applies to another connection.
func TestProxyPortReuseWhilePending(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	req := tcpSeg(browser, httpProxy, 1000, 1, packet.FlagACK|psh, connectLine)
	hs.pushLoop(req)
	<-hs.d.called
	hs.pushLoop(tcpSYN(browser, httpProxy, 50000))
	hs.h.expectNothing(t) // dropped
	hs.d.verdict <- true
	hs.expectPassed(t, req)

	tbl := newProxyTable()
	k := flowKey{proto: packet.ProtoTCP, src: browser, dst: httpProxy}
	now := time.Now()
	tbl.packet(k, proxyPacket{flags: packet.FlagSYN, seq: 1}, now, false)
	var a Address
	v := tbl.packet(k, proxyPacket{flags: packet.FlagACK, seq: 2, payload: []byte(connectLine), data: []byte{1}, addr: &a}, now, false)
	if v.act != pxDecide {
		t.Fatalf("act = %v", v.act)
	}
	tbl.drop(k, v.id) // overloaded
	tbl.packet(k, proxyPacket{flags: packet.FlagSYN, seq: 7}, now, false)
	if got := tbl.settle(k, v.id, true, now); got != nil {
		t.Fatal("a verdict for the old connection settled the new one")
	}
}

// Sequence numbers far apart never crash the receive loop.
func TestProxySequenceExtremes(t *testing.T) {
	tbl := newProxyTable()
	k := flowKey{proto: packet.ProtoTCP, src: browser, dst: httpProxy}
	now := time.Now()
	var a Address
	tbl.packet(k, proxyPacket{flags: packet.FlagSYN, seq: 0x7fffffff}, now, false) // nextSeq 0x80000000
	for _, seq := range []uint32{0, 0x80000000 - 1, 0xffffffff, 0x80000001} {
		tbl.packet(k, proxyPacket{flags: packet.FlagACK, seq: seq, payload: []byte("CONN"), data: []byte{1}, addr: &a}, now, false)
	}
}

// Replacing the handle (the proxy ports changed) keeps the connections
// already checked; the closing ACKs of a finished one pass.
func TestProxyTableSurvivesNewHandle(t *testing.T) {
	hs := startProxy(t, nil, time.Now)
	hs.pushLoop(tcpSYN(browser, httpProxy, 999))
	hs.h.expectSent(t)
	req := tcpSeg(browser, httpProxy, 1000, 1, packet.FlagACK|psh, connectLine)
	hs.pushLoop(req)
	<-hs.d.called
	hs.d.verdict <- true
	hs.expectPassed(t, req)
	hs.stop(t)

	next := startProxyTable(t, nil, time.Now, hs.b.proxyTable) // what Backend does across handles
	data := tcpSeg(browser, httpProxy, 1000+uint32(len(connectLine)), 40, packet.FlagACK|psh, "tls")
	next.pushLoop(data)
	next.expectPassed(t, data)
	fin := tcpSeg(browser, httpProxy, 1003+uint32(len(connectLine)), 40, packet.FlagACK|packet.FlagFIN, "")
	next.pushLoop(fin)
	next.expectPassed(t, fin)
	last := tcpSeg(browser, httpProxy, 1004+uint32(len(connectLine)), 41, packet.FlagACK, "")
	next.pushLoop(last)
	next.expectPassed(t, last)
	if n := next.b.stats.proxyReset.Load(); n != 0 {
		t.Fatalf("reset %d known connections", n)
	}
}
