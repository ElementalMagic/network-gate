package packet

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestParseIPv4TCP(t *testing.T) {
	b := make([]byte, 40)
	b[0] = 0x45
	b[9] = ProtoTCP
	copy(b[12:16], []byte{192, 168, 1, 10})
	copy(b[16:20], []byte{104, 18, 32, 47})
	b[20], b[21] = 0xc3, 0x50 // 50000
	b[22], b[23] = 0x01, 0xbb // 443
	b[32] = 5 << 4
	b[33] = FlagSYN
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 4 || p.Proto != ProtoTCP || p.TCPFlags != FlagSYN ||
		p.Src != netip.MustParseAddrPort("192.168.1.10:50000") || p.Dst != netip.MustParseAddrPort("104.18.32.47:443") {
		t.Fatalf("unexpected %+v", p)
	}
}

func TestParseIPv6UDP(t *testing.T) {
	b := make([]byte, 48+4)
	b[0] = 0x60
	b[6] = ProtoUDP
	src, dst := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2606:4700::6810:202f")
	s16, d16 := src.As16(), dst.As16()
	copy(b[8:24], s16[:])
	copy(b[24:40], d16[:])
	b[40], b[41] = 0x00, 0x35 // 53
	b[42], b[43] = 0xd4, 0x31 // 54321
	copy(b[48:], "abcd")
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 6 || p.Proto != ProtoUDP || p.Src.Port() != 53 || p.Dst.Port() != 54321 || string(p.Payload) != "abcd" {
		t.Fatalf("unexpected %+v", p)
	}
}

func TestParseDNSResponseCNAME(t *testing.T) {
	name := func(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeSuccess})
	b.EnableCompression()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(b.StartQuestions())
	must(b.Question(dnsmessage.Question{Name: name("ChatGPT.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	must(b.StartAnswers())
	must(b.CNAMEResource(dnsmessage.ResourceHeader{Name: name("chatgpt.com."), Class: dnsmessage.ClassINET, TTL: 300},
		dnsmessage.CNAMEResource{CNAME: name("chatgpt.com.cdn.cloudflare.net.")}))
	for _, ip := range []string{"104.18.32.47", "172.64.155.209"} {
		must(b.AResource(dnsmessage.ResourceHeader{Name: name("chatgpt.com.cdn.cloudflare.net."), Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()}))
	}
	msg, err := b.Finish()
	must(err)

	ans, err := ParseDNSResponse(msg)
	must(err)
	got := map[string]int{}
	for _, a := range ans {
		got[a.Name] = len(a.IPs)
		if a.TTL.Seconds() != 60 {
			t.Errorf("%s: TTL %v, want 60s", a.Name, a.TTL)
		}
	}
	if got["chatgpt.com"] != 2 || got["chatgpt.com.cdn.cloudflare.net"] != 2 {
		t.Fatalf("answers = %+v", ans)
	}
}
