package pfgate

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	afInet  = 2  // darwin AF_INET
	afInet6 = 30 // darwin AF_INET6
)

func ipv4Packet(proto byte, src, dst string, l4 []byte, optWords int, fragOff uint16) []byte {
	ihl := 20 + 4*optWords
	b := make([]byte, ihl+len(l4))
	b[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[6:], fragOff)
	b[8], b[9] = 64, proto
	copy(b[12:16], netip.MustParseAddr(src).AsSlice())
	copy(b[16:20], netip.MustParseAddr(dst).AsSlice())
	copy(b[ihl:], l4)
	return b
}

func ipv6Packet(next byte, src, dst string, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	b[6], b[7] = next, 64
	copy(b[8:24], netip.MustParseAddr(src).AsSlice())
	copy(b[24:40], netip.MustParseAddr(dst).AsSlice())
	copy(b[40:], payload)
	return b
}

func fragmentHeader(next byte, offset uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	b[0] = next
	binary.BigEndian.PutUint16(b[2:], offset<<3|1)
	return append(b, payload...)
}

func udpSegment(sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

func tcpSegment(sport, dport uint16) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	b[12], b[13] = 5<<4, 0x12
	return b
}

func dnsResponse(t *testing.T, name string, ttl uint32, ips ...string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, Response: true, RCode: dnsmessage.RCodeSuccess})
	b.EnableCompression()
	qn := dnsmessage.MustNewName(name + ".")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(b.StartQuestions())
	must(b.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	must(b.StartAnswers())
	for _, s := range ips {
		h := dnsmessage.ResourceHeader{Name: qn, Class: dnsmessage.ClassINET, TTL: ttl}
		if a := netip.MustParseAddr(s); a.Is4() {
			must(b.AResource(h, dnsmessage.AResource{A: a.As4()}))
		} else {
			must(b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()}))
		}
	}
	msg, err := b.Finish()
	must(err)
	return msg
}

// frame wraps an IP packet in the data link header of dlt.
func frame(dlt uint32, ip []byte) []byte {
	af := uint32(afInet)
	if ip[0]>>4 == 6 {
		af = afInet6
	}
	switch dlt {
	case dltNull:
		return append(binary.NativeEndian.AppendUint32(nil, af), ip...)
	case dltLoop:
		return append(binary.BigEndian.AppendUint32(nil, af), ip...)
	case dltEN10MB:
		et := uint16(0x0800)
		if af == afInet6 {
			et = 0x86dd
		}
		h := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
		return append(binary.BigEndian.AppendUint16(h, et), ip...)
	}
	return ip
}

func TestDNSFilter(t *testing.T) {
	resp := udpSegment(53, 51234, dnsResponse(t, "chatgpt.com", 300, "104.18.32.47"))
	packets := []struct {
		name string
		ip   []byte
		keep bool
	}{
		{"IPv4 DNS response", ipv4Packet(17, "8.8.8.8", "192.168.1.10", resp, 0, 0), true},
		{"IPv4 DNS response with IP options", ipv4Packet(17, "8.8.8.8", "192.168.1.10", resp, 2, 0), true},
		{"IPv4 first fragment of a response", ipv4Packet(17, "8.8.8.8", "192.168.1.10", resp, 0, 0x2000), true},
		{"IPv4 later fragment", ipv4Packet(17, "8.8.8.8", "192.168.1.10", resp, 0, 0x2010), false},
		{"IPv4 DNS query", ipv4Packet(17, "192.168.1.10", "8.8.8.8", udpSegment(51234, 53, nil), 0, 0), false},
		{"IPv4 other UDP", ipv4Packet(17, "1.1.1.1", "192.168.1.10", udpSegment(443, 53, nil), 0, 0), false},
		{"IPv4 TCP from port 53", ipv4Packet(6, "8.8.8.8", "192.168.1.10", tcpSegment(53, 40000), 0, 0), false},
		{"IPv6 DNS response", ipv6Packet(17, "2001:4860::8888", "2001:db8::10", resp), true},
		{"IPv6 fragmented DNS response", ipv6Packet(44, "2001:4860::8888", "2001:db8::10", fragmentHeader(17, 0, resp)), true},
		{"IPv6 later fragment", ipv6Packet(44, "2001:4860::8888", "2001:db8::10", fragmentHeader(17, 100, resp)), false},
		{"IPv6 DNS query", ipv6Packet(17, "2001:db8::10", "2001:4860::8888", udpSegment(51234, 53, nil)), false},
		{"IPv6 TCP from port 53", ipv6Packet(6, "2001:4860::8888", "2001:db8::10", tcpSegment(53, 40000)), false},
		{"not IP", []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, false},
		{"truncated IPv4", ipv4Packet(17, "8.8.8.8", "192.168.1.10", nil, 0, 0)[:20], false},
	}
	for _, dlt := range []uint32{dltNull, dltLoop, dltEN10MB, dltRaw} {
		prog, err := dnsFilter(dlt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bpf.Assemble(prog); err != nil {
			t.Fatalf("dlt %d: assemble: %v", dlt, err)
		}
		vm, err := bpf.NewVM(prog)
		if err != nil {
			t.Fatalf("dlt %d: %v", dlt, err)
		}
		for _, p := range packets {
			n, err := vm.Run(frame(dlt, p.ip))
			if err != nil {
				t.Fatalf("dlt %d %s: %v", dlt, p.name, err)
			}
			if (n > 0) != p.keep {
				t.Errorf("dlt %d %s: filter returned %d, want keep=%v", dlt, p.name, n, p.keep)
			}
		}
	}
	// Ethernet frames that are not IP (ARP) are dropped.
	prog, _ := dnsFilter(dltEN10MB)
	vm, _ := bpf.NewVM(prog)
	arp := append([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x06}, make([]byte, 28)...)
	if n, _ := vm.Run(arp); n != 0 {
		t.Errorf("ARP kept")
	}
	if _, err := dnsFilter(dltPflog); err == nil {
		t.Errorf("dnsFilter accepted DLT_PFLOG")
	}
}

func TestLinkPayload(t *testing.T) {
	ip := ipv4Packet(17, "8.8.8.8", "192.168.1.10", udpSegment(53, 1, nil), 0, 0)
	for _, dlt := range []uint32{dltNull, dltLoop, dltEN10MB, dltRaw} {
		got, ok := linkPayload(dlt, frame(dlt, ip))
		if !ok || !bytes.Equal(got, ip) {
			t.Errorf("dlt %d: payload = %x, %v", dlt, got, ok)
		}
	}
	if _, ok := linkPayload(dltNull, []byte{2, 0}); ok {
		t.Error("short DLT_NULL accepted")
	}
	if _, ok := linkPayload(dltEN10MB, frame(dltEN10MB, ip)[:13]); ok {
		t.Error("short Ethernet accepted")
	}
	arp := append(make([]byte, 12), 0x08, 0x06, 1, 2, 3)
	if _, ok := linkPayload(dltEN10MB, arp); ok {
		t.Error("ARP accepted")
	}
	if _, ok := linkPayload(dltPflog, ip); ok {
		t.Error("unknown DLT accepted")
	}
}

// bpfRecord builds one darwin bpf_hdr record (without trailing alignment).
func bpfRecord(hdrlen int, pkt []byte, datalen int) []byte {
	b := make([]byte, hdrlen, hdrlen+len(pkt))
	binary.NativeEndian.PutUint32(b[0:], 1700000000)
	binary.NativeEndian.PutUint32(b[4:], 123456)
	binary.NativeEndian.PutUint32(b[8:], uint32(len(pkt)))
	binary.NativeEndian.PutUint32(b[12:], uint32(datalen))
	binary.NativeEndian.PutUint16(b[16:], uint16(hdrlen))
	return append(b, pkt...)
}

func TestBPFRecords(t *testing.T) {
	p1 := bytes.Repeat([]byte{1}, 61) // odd lengths force alignment padding
	p2 := bytes.Repeat([]byte{2}, 14)
	p3 := bytes.Repeat([]byte{3}, 99)
	var buf []byte
	pad := func() {
		for len(buf)%4 != 0 {
			buf = append(buf, 0xee)
		}
	}
	buf = append(buf, bpfRecord(18, p1, 61)...) // hdrlen 18 (Ethernet: aligns the IP header)
	pad()
	buf = append(buf, bpfRecord(20, p2, 14)...) // hdrlen 20 (DLT_NULL)
	pad()
	buf = append(buf, bpfRecord(18, p3, 1500)...) // last record: no trailing padding, truncated capture

	var got [][]byte
	var trunc []bool
	bpfRecords(buf, func(pkt []byte, truncated bool) {
		got = append(got, slices.Clone(pkt))
		trunc = append(trunc, truncated)
	})
	if len(got) != 3 || !bytes.Equal(got[0], p1) || !bytes.Equal(got[1], p2) || !bytes.Equal(got[2], p3) {
		t.Fatalf("records = %x", got)
	}
	if !slices.Equal(trunc, []bool{false, false, true}) {
		t.Errorf("truncated = %v", trunc)
	}

	// A record claiming more data than the buffer holds ends the walk.
	n := 0
	bpfRecords(bpfRecord(18, p1, 61)[:40], func([]byte, bool) { n++ })
	small := bpfRecord(18, p1, 61)
	binary.NativeEndian.PutUint16(small[16:], 10) // hdrlen shorter than struct bpf_hdr
	bpfRecords(small, func([]byte, bool) { n++ })
	bpfRecords(nil, func([]byte, bool) { n++ })
	if n != 0 {
		t.Errorf("%d records from malformed buffers", n)
	}
}

func TestDNSAnswers(t *testing.T) {
	msg := dnsResponse(t, "chatgpt.com", 120, "104.18.32.47", "2606:4700::6812:202f")
	got := dnsAnswers(ipv4Packet(17, "8.8.8.8", "192.168.1.10", udpSegment(53, 5353, msg), 0, 0))
	if len(got) != 1 || got[0].Name != "chatgpt.com" || len(got[0].IPs) != 2 || got[0].TTL != 120*time.Second {
		t.Fatalf("answers = %+v", got)
	}
	got = dnsAnswers(ipv6Packet(17, "2001:4860::8888", "2001:db8::10", udpSegment(53, 5353, msg)))
	if len(got) != 1 {
		t.Fatalf("IPv6 answers = %+v", got)
	}
	if got := dnsAnswers(ipv4Packet(17, "192.168.1.10", "8.8.8.8", udpSegment(5353, 53, msg), 0, 0)); got != nil {
		t.Errorf("answers from a packet to port 53: %+v", got)
	}
	if got := dnsAnswers(ipv4Packet(17, "8.8.8.8", "192.168.1.10", udpSegment(53, 5353, []byte{1, 2, 3}), 0, 0)); got != nil {
		t.Errorf("answers from garbage: %+v", got)
	}
}
