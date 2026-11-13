package windivert

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"netgate/internal/packet"
)

// Checksum returns the Internet checksum (RFC 1071) of b. Computed over
// data that already contains a correct checksum it returns 0.
func Checksum(b []byte) uint16 { return fold(sum(0, b)) }

// transportChecksum returns the TCP/UDP checksum of segment seg (whose
// checksum field must be zero) including the IPv4 or IPv6 pseudo-header.
// src and dst must be of the packet's address family.
func transportChecksum(src, dst netip.Addr, proto uint8, seg []byte) uint16 {
	acc := sum(0, src.AsSlice())
	acc = sum(acc, dst.AsSlice())
	// IPv4: zero, proto, 16-bit length. IPv6: 32-bit length, 3 zero bytes,
	// next header. Both add up to the same one's-complement sum because
	// 2^16 ≡ 1 (mod 2^16-1).
	acc += uint64(proto) + uint64(len(seg))
	return fold(sum(acc, seg))
}

// sum adds b, as big-endian 16-bit words, to a running sum.
func sum(acc uint64, b []byte) uint64 {
	for len(b) >= 2 {
		acc += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		acc += uint64(b[0]) << 8
	}
	return acc
}

// fold reduces a running sum to 16 bits with end-around carry and
// complements it.
func fold(acc uint64) uint16 {
	for acc > 0xffff {
		acc = acc>>16 + acc&0xffff
	}
	return ^uint16(acc)
}

// buildRST returns an inbound TCP RST|ACK from the destination of syn back
// to its sender that acknowledges the SYN. Delivered to a socket in
// SYN-SENT, it makes connect() fail at once with "connection refused"
// (RFC 793 §3.9) instead of timing out. Checksums are filled in.
func buildRST(syn []byte) ([]byte, error) {
	syn = trimIP(syn)
	p, err := packet.Parse(syn)
	if err != nil {
		return nil, err
	}
	if p.Proto != packet.ProtoTCP || p.TCPFlags&packet.FlagSYN == 0 {
		return nil, errors.New("windivert: not a TCP SYN")
	}
	seq := binary.BigEndian.Uint32(syn[p.HeaderLen+4:])
	ack := seq + 1 + uint32(len(p.Payload)) // TCP Fast Open SYNs carry data
	src, dst := p.Dst.Addr(), p.Src.Addr()

	var out, tcp []byte
	if p.Version == 4 {
		out = make([]byte, 20+20)
		ip := out[:20]
		ip[0] = 0x45 // version 4, 20-byte header
		binary.BigEndian.PutUint16(ip[2:], uint16(len(out)))
		ip[6] = 0x40 // don't fragment
		ip[8] = 64   // TTL
		ip[9] = packet.ProtoTCP
		copy(ip[12:16], src.AsSlice())
		copy(ip[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(ip[10:], Checksum(ip))
		tcp = out[20:]
	} else {
		out = make([]byte, 40+20)
		ip := out[:40]
		ip[0] = 0x60 // version 6
		binary.BigEndian.PutUint16(ip[4:], 20)
		ip[6] = packet.ProtoTCP
		ip[7] = 64 // hop limit
		copy(ip[8:24], src.AsSlice())
		copy(ip[24:40], dst.AsSlice())
		tcp = out[40:]
	}
	binary.BigEndian.PutUint16(tcp[0:], p.Dst.Port())
	binary.BigEndian.PutUint16(tcp[2:], p.Src.Port())
	binary.BigEndian.PutUint32(tcp[8:], ack) // sequence number stays 0
	tcp[12] = 5 << 4                         // 20-byte header
	tcp[13] = packet.FlagRST | packet.FlagACK
	binary.BigEndian.PutUint16(tcp[16:], transportChecksum(src, dst, packet.ProtoTCP, tcp))
	return out, nil
}

// trimIP cuts b to the length its IP header declares, dropping link-layer
// padding so payload lengths come out right.
func trimIP(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	var n int
	switch b[0] >> 4 {
	case 4:
		if len(b) >= 4 {
			n = int(binary.BigEndian.Uint16(b[2:4]))
		}
	case 6:
		if len(b) >= 6 {
			if pl := int(binary.BigEndian.Uint16(b[4:6])); pl > 0 { // 0: jumbogram
				n = 40 + pl
			}
		}
	}
	if n > 0 && n < len(b) {
		return b[:n]
	}
	return b
}
