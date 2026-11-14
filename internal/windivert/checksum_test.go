package windivert

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"

	"netgate/internal/packet"
)

// Reference packets built with scapy 2.6.1, which computed the checksums.
const (
	// 192.168.1.10:51234 → 104.18.32.47:443 SYN, seq 0x12345678, MSS option.
	refSYN4 = "4500002c1c46400080069492c0a8010a6812202fc82201bb12345678000000006002faf020b80000020405b4"
	// The RST|ACK answering it: TTL 64, DF, seq 0, ack 0x12345679, window 0.
	refRST4 = "45000028000040004006f0dc6812202fc0a8010a01bbc82200000000123456795014000033520000"
	// [2001:db8::10]:51235 → [2606:4700::6812:202f]:443 SYN, seq 0xffffffff.
	refSYN6 = "600000000018064020010db80000000000000000000000102606470000000000000000006812202fc82301bbffffffff000000006002fd20ae2a0000020405a0"
	// The RST|ACK answering it: hop limit 64, ack wraps to 0.
	refRST6 = "60000000001406402606470000000000000000006812202f20010db800000000000000000000001001bbc823000000000000000050140000c2e10000"
	// 10.0.0.2:40000 → 8.8.4.4:443 UDP with a 17-byte payload.
	refUDP4 = "4500002d00070000401164ac0a000002080804049c4001bb00195f4b717569632d697368207061796c6f616421"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestChecksumKnownVectors(t *testing.T) {
	for _, c := range []struct {
		name string
		data string
		want uint16
	}{
		{"RFC 1071 §3 example", "0001f203f4f5f6f7", 0x220d},
		{"IPv4 header", "450000730000400040110000c0a80001c0a800c7", 0xb861},
		{"odd length", "0001f203f4f5f6f7aa", 0x780c}, // 0xddf2 + 0xaa00 = 0x187f2 → 0x87f3 → ^
		{"empty", "", 0xffff},
	} {
		if got := Checksum(unhex(t, c.data)); got != c.want {
			t.Errorf("%s: Checksum = %#04x, want %#04x", c.name, got, c.want)
		}
	}
}

// TestChecksumReferencePackets recomputes every checksum of the scapy
// packets with the checksum field zeroed.
func TestChecksumReferencePackets(t *testing.T) {
	for _, s := range []string{refSYN4, refRST4, refSYN6, refRST6, refUDP4} {
		b := unhex(t, s)
		p, err := packet.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if p.Version == 4 {
			if got := Checksum(b[:p.HeaderLen]); got != 0 {
				t.Errorf("%s: IPv4 header does not verify (%#04x)", s[:16], got)
			}
		}
		off := 16 // TCP checksum offset
		if p.Proto == packet.ProtoUDP {
			off = 6
		}
		seg := bytes.Clone(b[p.HeaderLen:])
		want := binary.BigEndian.Uint16(seg[off:])
		seg[off], seg[off+1] = 0, 0
		if got := transportChecksum(p.Src.Addr(), p.Dst.Addr(), uint8(p.Proto), seg); got != want {
			t.Errorf("%s: transport checksum = %#04x, want %#04x", s[:16], got, want)
		}
	}
}

func TestBuildRST(t *testing.T) {
	for _, c := range []struct{ name, syn, want string }{
		{"IPv4", refSYN4, refRST4},
		{"IPv6", refSYN6, refRST6},
	} {
		got, err := buildRST(unhex(t, c.syn))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if want := unhex(t, c.want); !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x\nwant %x", c.name, got, want)
		}
	}
}

func TestBuildRSTIgnoresPadding(t *testing.T) {
	syn := append(unhex(t, refSYN4), 0, 0, 0, 0, 0, 0)
	got, err := buildRST(syn)
	if err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, refRST4); !bytes.Equal(got, want) {
		t.Errorf("padded SYN:\n got %x\nwant %x", got, want)
	}
}

func TestBuildRSTFastOpen(t *testing.T) {
	// A SYN carrying 5 bytes of data must be acknowledged past them.
	syn := unhex(t, refSYN4)
	syn = append(syn, "hello"...)
	binary.BigEndian.PutUint16(syn[2:], uint16(len(syn)))
	rst, err := buildRST(syn)
	if err != nil {
		t.Fatal(err)
	}
	if ack := binary.BigEndian.Uint32(rst[20+8:]); ack != 0x12345678+1+5 {
		t.Errorf("ack = %#x, want %#x", ack, 0x12345678+1+5)
	}
	p, _ := packet.Parse(rst)
	if got := transportChecksum(p.Src.Addr(), p.Dst.Addr(), packet.ProtoTCP, rst[20:]); got != 0 {
		t.Errorf("RST TCP checksum does not verify (%#04x)", got)
	}
}

func TestBuildRSTRejectsNonSYN(t *testing.T) {
	if _, err := buildRST(unhex(t, refUDP4)); err == nil {
		t.Error("UDP packet accepted")
	}
	if _, err := buildRST(unhex(t, refRST4)); err == nil {
		t.Error("RST accepted as a SYN")
	}
	if _, err := buildRST(nil); err == nil {
		t.Error("empty packet accepted")
	}
}

func TestBuildRSTMidConnection(t *testing.T) {
	src, dst := netip.MustParseAddrPort("10.0.0.2:50000"), netip.MustParseAddrPort("104.18.32.47:443")
	for _, flags := range []uint8{packet.FlagACK, packet.FlagACK | packet.FlagFIN} {
		out := make([]byte, 40, 45)
		out[0], out[8], out[9] = 0x45, 64, packet.ProtoTCP
		binary.BigEndian.PutUint16(out[2:], 45)
		copy(out[12:], src.Addr().AsSlice())
		copy(out[16:], dst.Addr().AsSlice())
		binary.BigEndian.PutUint16(out[20:], src.Port())
		binary.BigEndian.PutUint16(out[22:], dst.Port())
		binary.BigEndian.PutUint32(out[24:], 7000) // seq
		binary.BigEndian.PutUint32(out[28:], 9000) // ack
		out[32], out[33] = 5<<4, flags
		out = append(out, "hello"...)
		rst, err := buildRST(out)
		if err != nil {
			t.Fatal(err)
		}
		wantAck := uint32(7005)
		if flags&packet.FlagFIN != 0 {
			wantAck++
		}
		if seq, ack := binary.BigEndian.Uint32(rst[24:]), binary.BigEndian.Uint32(rst[28:]); seq != 9000 || ack != wantAck {
			t.Errorf("flags %#x: RST seq=%d ack=%d, want seq=9000 ack=%d", flags, seq, ack, wantAck)
		}
		if Checksum(rst[:20]) != 0 || transportChecksum(dst.Addr(), src.Addr(), packet.ProtoTCP, rst[20:]) != 0 {
			t.Error("bad checksums")
		}
	}
}
