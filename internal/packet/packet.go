// Package packet parses raw IPv4/IPv6 packets (TCP/UDP) and DNS responses.
// It is shared by the packet-level backends (pf on macOS, WinDivert on Windows).
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	ProtoTCP = 6
	ProtoUDP = 17
)

// TCP flag bits.
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagACK = 0x10
)

type Packet struct {
	Version  int // 4 or 6
	Proto    int // ProtoTCP, ProtoUDP or another IP protocol number
	Src, Dst netip.AddrPort
	TCPFlags uint8 // valid when Proto == ProtoTCP
	// HeaderLen is the IP header length (including IPv6 extension headers
	// that were skipped); L4 starts here.
	HeaderLen int
	// Payload is the TCP/UDP payload (nil for other protocols).
	Payload []byte
}

var errShort = errors.New("packet: truncated")

// Parse decodes an IP packet. Ports are zero for non-TCP/UDP protocols.
func Parse(b []byte) (Packet, error) {
	if len(b) < 1 {
		return Packet{}, errShort
	}
	var p Packet
	var src, dst netip.Addr
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return p, errShort
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return p, errShort
		}
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return p, errors.New("packet: non-first IPv4 fragment")
		}
		p.Version, p.Proto, p.HeaderLen = 4, int(b[9]), ihl
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 40 {
			return p, errShort
		}
		p.Version = 6
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		next, off := int(b[6]), 40
		// Skip hop-by-hop, routing, fragment and destination options headers.
		for next == 0 || next == 43 || next == 44 || next == 60 {
			if len(b) < off+8 {
				return p, errShort
			}
			if next == 44 {
				if binary.BigEndian.Uint16(b[off+2:off+4])&0xfff8 != 0 {
					return p, errors.New("packet: non-first IPv6 fragment")
				}
				next, off = int(b[off]), off+8
				continue
			}
			next, off = int(b[off]), off+8*(int(b[off+1])+1)
		}
		p.Proto, p.HeaderLen = next, off
	default:
		return p, errors.New("packet: not IPv4/IPv6")
	}

	l4 := b[p.HeaderLen:]
	var sport, dport uint16
	switch p.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return p, errShort
		}
		sport, dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		p.TCPFlags = l4[13]
		if off := int(l4[12]>>4) * 4; off >= 20 && off <= len(l4) {
			p.Payload = l4[off:]
		}
	case ProtoUDP:
		if len(l4) < 8 {
			return p, errShort
		}
		sport, dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		p.Payload = l4[8:]
	}
	p.Src, p.Dst = netip.AddrPortFrom(src, sport), netip.AddrPortFrom(dst, dport)
	return p, nil
}

// Answer maps a queried name to the addresses it finally resolved to.
type Answer struct {
	Name string // the name the client asked for (CNAMEs followed), lower case, no trailing dot
	IPs  []netip.Addr
	TTL  time.Duration // smallest TTL along the chain
}

// ParseDNSResponse extracts A/AAAA results from a DNS response, attributing
// them to the question name as well as to every CNAME in between, so that
// "chatgpt.com CNAME chatgpt.com.cdn.cloudflare.net A 104.18.32.47" yields
// both names → 104.18.32.47. Queries and responses without answers return nil.
func ParseDNSResponse(msg []byte) ([]Answer, error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return nil, err
	}
	if !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return nil, nil
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return nil, err
	}
	rrs, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}

	type addrSet struct {
		ips []netip.Addr
		ttl uint32
	}
	addrs := map[string]*addrSet{}
	cname := map[string]string{} // alias → target
	ttlOf := map[string]uint32{}
	for _, rr := range rrs {
		name := norm(rr.Header.Name.String())
		switch body := rr.Body.(type) {
		case *dnsmessage.AResource:
			s := addrs[name]
			if s == nil {
				s = &addrSet{ttl: rr.Header.TTL}
				addrs[name] = s
			}
			s.ips = append(s.ips, netip.AddrFrom4(body.A))
			s.ttl = min(s.ttl, rr.Header.TTL)
		case *dnsmessage.AAAAResource:
			s := addrs[name]
			if s == nil {
				s = &addrSet{ttl: rr.Header.TTL}
				addrs[name] = s
			}
			s.ips = append(s.ips, netip.AddrFrom16(body.AAAA))
			s.ttl = min(s.ttl, rr.Header.TTL)
		case *dnsmessage.CNAMEResource:
			cname[name] = norm(body.CNAME.String())
			ttlOf[name] = rr.Header.TTL
		}
	}

	var out []Answer
	seen := map[string]bool{}
	emit := func(start string) {
		chain := []string{start}
		ttl := ^uint32(0)
		name := start
		for i := 0; i < 16; i++ { // bounded: CNAME loops exist in the wild
			if s, ok := addrs[name]; ok {
				ttl = min(ttl, s.ttl)
				for _, n := range chain {
					if !seen[n] {
						seen[n] = true
						out = append(out, Answer{Name: n, IPs: s.ips, TTL: time.Duration(ttl) * time.Second})
					}
				}
				return
			}
			next, ok := cname[name]
			if !ok {
				return
			}
			ttl = min(ttl, ttlOf[name])
			name = next
			chain = append(chain, name)
		}
	}
	for _, q := range qs {
		if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA {
			emit(norm(q.Name.String()))
		}
	}
	// Records not reachable from the question (rare) still carry information.
	for name := range addrs {
		emit(name)
	}
	return out, nil
}

func norm(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
