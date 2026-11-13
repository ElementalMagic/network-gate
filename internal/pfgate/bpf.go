package pfgate

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/net/bpf"

	"netgate/internal/packet"
)

// Data link types as numbered by darwin's <net/bpf.h>.
const (
	dltNull   = 0   // 4-byte address family header (lo0, utun, gif)
	dltEN10MB = 1   // Ethernet (en*, bridge*)
	dltRaw    = 12  // bare IP packet
	dltLoop   = 108 // like dltNull with the family in network byte order
	dltPflog  = 117 // struct pfloghdr, then the IP packet
)

const (
	bpfAlignment = 4  // darwin BPF_ALIGNMENT: sizeof(int32_t), also on 64-bit
	bpfHdrLen    = 18 // SIZEOF_BPF_HDR: struct bpf_hdr without tail padding
	snapLen      = 1 << 18
)

func bpfWordAlign(n int) int { return (n + bpfAlignment - 1) &^ (bpfAlignment - 1) }

// bpfRecords calls fn with each packet in a buffer read from a darwin BPF
// device. Each record is a struct bpf_hdr (struct timeval32 bh_tstamp,
// u_int32 bh_caplen, u_int32 bh_datalen, u_short bh_hdrlen) followed, at
// bh_hdrlen, by bh_caplen captured bytes; records start BPF_WORDALIGNed.
// truncated is true when fewer bytes were captured than were on the wire.
func bpfRecords(buf []byte, fn func(pkt []byte, truncated bool)) {
	for len(buf) >= bpfHdrLen {
		caplen := binary.NativeEndian.Uint32(buf[8:12])
		datalen := binary.NativeEndian.Uint32(buf[12:16])
		hdrlen := int(binary.NativeEndian.Uint16(buf[16:18]))
		if hdrlen < bpfHdrLen || uint64(hdrlen)+uint64(caplen) > uint64(len(buf)) {
			return
		}
		end := hdrlen + int(caplen)
		fn(buf[hdrlen:end], caplen < datalen)
		next := bpfWordAlign(end)
		if next >= len(buf) {
			return
		}
		buf = buf[next:]
	}
}

// linkPayload strips the data link header and returns the IP packet.
func linkPayload(dlt uint32, b []byte) ([]byte, bool) {
	switch dlt {
	case dltNull, dltLoop:
		if len(b) < 4 {
			return nil, false
		}
		return b[4:], true
	case dltRaw:
		return b, true
	case dltEN10MB:
		if len(b) < 14 {
			return nil, false
		}
		if et := binary.BigEndian.Uint16(b[12:14]); et != 0x0800 && et != 0x86dd {
			return nil, false
		}
		return b[14:], true
	}
	return nil, false
}

// dnsFilter returns a kernel filter keeping only UDP packets from port 53
// (DNS responses) for the data link type. IPv4 non-first fragments are
// dropped; IPv6 UDP is accepted directly after the fixed header or behind
// one fragment header (first fragment only).
func dnsFilter(dlt uint32) ([]bpf.Instruction, error) {
	p := newProgram()
	var l uint32 // link header length
	switch dlt {
	case dltEN10MB:
		l = 14
		p.add(bpf.LoadAbsolute{Off: 12, Size: 2}) // ethertype
		p.jumpIf(bpf.JumpEqual, 0x0800, "v4", "")
		p.jumpIf(bpf.JumpEqual, 0x86dd, "v6", "drop")
	case dltNull, dltLoop, dltRaw:
		// The family header is host order on lo0 but network order on
		// utun, so look at the IP version nibble instead.
		if dlt != dltRaw {
			l = 4
		}
		p.add(bpf.LoadAbsolute{Off: l, Size: 1}, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0})
		p.jumpIf(bpf.JumpEqual, 0x40, "v4", "")
		p.jumpIf(bpf.JumpEqual, 0x60, "v6", "drop")
	default:
		return nil, fmt.Errorf("unsupported data link type %d", dlt)
	}

	p.label("v4")
	p.add(bpf.LoadAbsolute{Off: l + 9, Size: 1}) // protocol
	p.jumpIf(bpf.JumpEqual, packet.ProtoUDP, "", "drop")
	p.add(bpf.LoadAbsolute{Off: l + 6, Size: 2}) // flags + fragment offset
	p.jumpIf(bpf.JumpBitsSet, 0x1fff, "drop", "")
	p.add(bpf.LoadMemShift{Off: l})          // X = IPv4 header length
	p.add(bpf.LoadIndirect{Off: l, Size: 2}) // UDP source port
	p.jumpIf(bpf.JumpEqual, 53, "accept", "drop")

	p.label("v6")
	p.add(bpf.LoadAbsolute{Off: l + 6, Size: 1}) // next header
	p.jumpIf(bpf.JumpEqual, packet.ProtoUDP, "", "frag6")
	p.add(bpf.LoadAbsolute{Off: l + 40, Size: 2})
	p.jumpIf(bpf.JumpEqual, 53, "accept", "drop")
	p.label("frag6")
	p.jumpIf(bpf.JumpEqual, 44, "", "drop")
	p.add(bpf.LoadAbsolute{Off: l + 40, Size: 1}) // fragment header: next header
	p.jumpIf(bpf.JumpEqual, packet.ProtoUDP, "", "drop")
	p.add(bpf.LoadAbsolute{Off: l + 42, Size: 2}) // fragment offset + flags
	p.jumpIf(bpf.JumpBitsSet, 0xfff8, "drop", "")
	p.add(bpf.LoadAbsolute{Off: l + 48, Size: 2})
	p.jumpIf(bpf.JumpEqual, 53, "accept", "drop")

	p.label("accept")
	p.add(bpf.RetConstant{Val: snapLen})
	p.label("drop")
	p.add(bpf.RetConstant{Val: 0})
	return p.build()
}

// program assembles classic BPF with symbolic jump targets.
type program struct {
	ins    []bpf.Instruction
	labels map[string]int
	jumps  []pendingJump
}

type pendingJump struct {
	at   int
	t, f string // target labels; "" = next instruction
}

func newProgram() *program { return &program{labels: map[string]int{}} }

func (p *program) add(ins ...bpf.Instruction) { p.ins = append(p.ins, ins...) }

func (p *program) label(name string) { p.labels[name] = len(p.ins) }

func (p *program) jumpIf(cond bpf.JumpTest, val uint32, t, f string) {
	p.jumps = append(p.jumps, pendingJump{at: len(p.ins), t: t, f: f})
	p.ins = append(p.ins, bpf.JumpIf{Cond: cond, Val: val})
}

func (p *program) build() ([]bpf.Instruction, error) {
	for _, j := range p.jumps {
		skip := func(label string) (uint8, error) {
			if label == "" {
				return 0, nil
			}
			to, ok := p.labels[label]
			if d := to - j.at - 1; ok && d >= 0 && d <= 255 {
				return uint8(d), nil
			}
			return 0, fmt.Errorf("bpf: bad jump from %d to %q", j.at, label)
		}
		ins := p.ins[j.at].(bpf.JumpIf)
		var err error
		if ins.SkipTrue, err = skip(j.t); err != nil {
			return nil, err
		}
		if ins.SkipFalse, err = skip(j.f); err != nil {
			return nil, err
		}
		p.ins[j.at] = ins
	}
	return p.ins, nil
}

// dnsAnswers extracts the answers of a DNS response carried in an IP packet.
func dnsAnswers(ip []byte) []packet.Answer {
	p, err := packet.Parse(ip)
	if err != nil || p.Proto != packet.ProtoUDP || p.Src.Port() != 53 || len(p.Payload) == 0 {
		return nil
	}
	answers, err := packet.ParseDNSResponse(p.Payload)
	if err != nil {
		return nil
	}
	return answers
}
