package pfgate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/packet"
	"netgate/internal/procinfo"
)

// Layout of darwin's struct pfloghdr (xnu bsd/net/if_pflog.h):
//
//	u_int8_t  length;          // 0: PFLOG_REAL_HDRLEN = offsetof(pad) = 61
//	sa_family_t af;            // 1 (u_int8_t on darwin)
//	u_int8_t  action;          // 2
//	u_int8_t  reason;          // 3
//	char      ifname[16];      // 4
//	char      ruleset[16];     // 20: anchor name (last path component)
//	u_int32_t rulenr;          // 36: network byte order
//	u_int32_t subrulenr;       // 40: network byte order; rule number inside the anchor
//	uid_t     uid;             // 44
//	pid_t     pid;             // 48
//	uid_t     rule_uid;        // 52
//	pid_t     rule_pid;        // 56
//	u_int8_t  dir;             // 60
//	u_int8_t  pad[3];          // 61
//
// The packet follows at BPF_WORDALIGN(length).
const (
	pflogRealHdrLen = 61
	pflogNameSize   = 16
	pfDrop          = 1 // PF_DROP
	pfOut           = 2 // PF_OUT
	noPID           = 99999 + 1
)

type pflogHdr struct {
	AF        uint8
	Action    uint8
	Reason    uint8
	Ifname    string
	Ruleset   string
	RuleNr    uint32
	SubruleNr uint32
	UID       uint32
	PID       int32
	Dir       uint8
}

// parsePflog splits a DLT_PFLOG record into its header and IP packet.
func parsePflog(b []byte) (pflogHdr, []byte, error) {
	if len(b) < pflogRealHdrLen {
		return pflogHdr{}, nil, errors.New("pflog: short header")
	}
	n := int(b[0])
	off := bpfWordAlign(n)
	if n < pflogRealHdrLen || off > len(b) {
		return pflogHdr{}, nil, fmt.Errorf("pflog: bad header length %d", n)
	}
	cstr := func(s []byte) string {
		if i := bytes.IndexByte(s, 0); i >= 0 {
			s = s[:i]
		}
		return string(s)
	}
	h := pflogHdr{
		AF: b[1], Action: b[2], Reason: b[3],
		Ifname:    cstr(b[4:20]),
		Ruleset:   cstr(b[20:36]),
		RuleNr:    binary.BigEndian.Uint32(b[36:40]),
		SubruleNr: binary.BigEndian.Uint32(b[40:44]),
		UID:       binary.NativeEndian.Uint32(b[44:48]),
		PID:       int32(binary.NativeEndian.Uint32(b[48:52])),
		Dir:       b[60],
	}
	return h, b[off:], nil
}

// view is what the pflog reader needs to explain a block. The run loop
// publishes a new one whenever the ruleset or the verdicts change.
type view struct {
	gateReason string
	specs      []ruleSpec
	refs       []ruleRef // by pf rule number in the anchor
	verdicts   map[vkey]verdict
	infos      map[ifaceKey]*egress.Info
}

// spec finds the netgate rule a block belongs to: by pf rule number, or by
// matching the destination like the policy engine does.
func (v *view) spec(h pflogHdr, dst netip.Addr, names []string) (ruleSpec, bool) {
	if n := int(h.SubruleNr); h.SubruleNr < uint32(len(v.refs)) && !v.refs[n].Pass && v.refs[n].Spec >= 0 {
		return v.specs[v.refs[n].Spec], true
	}
	for _, sp := range v.specs {
		if sp.Action != config.ActionAllow &&
			(sp.rule.Matcher.MatchIP(dst) || slices.ContainsFunc(names, sp.rule.Matcher.MatchHost)) {
			return sp, true
		}
	}
	return ruleSpec{}, false
}

// blockEvent describes a packet pf dropped. names are the DNS names known
// for the destination, most specific first.
func (v *view) blockEvent(h pflogHdr, p packet.Packet, names []string, now time.Time) eventlog.Event {
	dst := p.Dst.Addr().Unmap()
	ev := eventlog.Event{
		Time: now.UTC(), Verdict: eventlog.VerdictBlock, Backend: "pf", Proto: protoName(p.Proto),
		Host: dst.String(), Port: p.Dst.Port(), DestIP: dst.String(), Interface: h.Ifname,
	}
	if len(names) > 0 {
		ev.Host = names[0]
	}
	if p.Src.Port() != 0 {
		ev.Client = p.Src.String()
	}
	fam := p.Version
	if fam != 4 && fam != 6 {
		fam = familyOf(dst)
	}
	k := ifaceKey{h.Ifname, fam}
	if info := v.infos[k]; info != nil {
		ev.VisibleCountry = info.Country
		if info.PublicIP.IsValid() {
			ev.VisibleIP = info.PublicIP.String()
		}
	}
	sp, ok := v.spec(h, dst, names)
	if !ok {
		ev.Reason = "pf: blocked by netgate anchor (rule unknown)"
		return ev
	}
	ev.Rule, ev.Action = sp.Name, sp.Action
	switch sp.Action {
	case config.ActionCheck:
		ev.AllowedCountries = sp.Countries
		country := ev.VisibleCountry
		if country == "" {
			country = "country unknown"
		}
		ev.Reason = fmt.Sprintf("pf: rule %s: interface %s (%s) not allowed", sp.Name, h.Ifname, country)
		if v.gateReason != "" {
			ev.Reason = v.gateReason
		} else if vd, ok := v.verdicts[vkey{sp.id, k}]; ok && vd.Reason != "" {
			ev.Reason += ": " + vd.Reason
		} else {
			ev.Reason += ": not verified"
		}
	default:
		ev.Reason = "pf: blocked by rule " + sp.Name
	}
	return ev
}

func protoName(p int) string {
	switch p {
	case packet.ProtoTCP:
		return "tcp"
	case packet.ProtoUDP:
		return "udp"
	case 1, 58:
		return "icmp"
	}
	return fmt.Sprintf("ip/%d", p)
}

// handlePflog records one pflog record if it is a drop by this anchor.
func (s *session) handlePflog(rec []byte, now time.Time, m *merger) {
	h, ip, err := parsePflog(rec)
	if err != nil || h.Action != pfDrop || h.Dir != pfOut || h.Ruleset != s.base {
		return
	}
	p, err := packet.Parse(ip)
	if err != nil {
		return
	}
	k := blockKey{p.Dst.Addr(), p.Dst.Port(), h.Ifname}
	if !m.add(k, now) {
		return
	}
	v := s.view.Load()
	if v == nil {
		return
	}
	ev := v.blockEvent(h, p, s.eng.DNS().Hosts(p.Dst.Addr()), now)
	if pr := s.process(h.PID, p); pr != nil {
		ev.PID, ev.Process, ev.ProcessPath, ev.ProcessChain = pr.PID, pr.Name, pr.Path, pr.Chain()
	}
	m.open(k, ev, now)
	s.eng.Record(ev)
}

// process identifies the sender: pflog carries a PID only for "log (user)"
// rules and only where the kernel fills it, so fall back to looking up the
// owner of the local socket.
func (s *session) process(pid int32, p packet.Packet) *procinfo.Process {
	if pid > 0 && pid < noPID {
		if pr, err := procinfo.ByPID(int(pid)); err == nil {
			return pr
		}
	}
	if lookup := s.eng.ProcessLookup; lookup != nil && (p.Proto == packet.ProtoTCP || p.Proto == packet.ProtoUDP) {
		if pr, err := lookup(protoName(p.Proto), p.Src); err == nil {
			return pr
		}
	}
	return nil
}

// blockKey identifies repeated blocks (retransmissions, QUIC packets) of
// one flow through one interface.
type blockKey struct {
	ip    netip.Addr
	port  uint16
	iface string
}

// merger coalesces repeated blocks. The first block of a key is recorded at
// once and opens a window; further blocks within the window are counted and
// recorded as one event whose Count is their number when the window ends.
type merger struct {
	window  time.Duration
	pending map[blockKey]*pendingBlock
	ready   []eventlog.Event
}

type pendingBlock struct {
	ev          eventlog.Event
	first, last time.Time
	repeats     int
}

func newMerger(window time.Duration) *merger {
	return &merger{window: window, pending: map[blockKey]*pendingBlock{}}
}

// add counts a block of k and reports whether it opens a new window, in
// which case the caller records a full event and passes it to open.
func (m *merger) add(k blockKey, now time.Time) bool {
	p := m.pending[k]
	if p == nil {
		return true
	}
	if now.Sub(p.first) < m.window {
		p.repeats++
		p.last = now
		return false
	}
	m.end(k, p)
	return true
}

func (m *merger) open(k blockKey, ev eventlog.Event, now time.Time) {
	m.pending[k] = &pendingBlock{ev: ev, first: now, last: now}
}

func (m *merger) end(k blockKey, p *pendingBlock) {
	delete(m.pending, k)
	if p.repeats > 0 {
		ev := p.ev
		ev.Time, ev.Count = p.last.UTC(), p.repeats
		m.ready = append(m.ready, ev)
	}
}

// flush returns the summaries of windows that have ended (all of them if all).
func (m *merger) flush(now time.Time, all bool) []eventlog.Event {
	for k, p := range m.pending {
		if all || now.Sub(p.first) >= m.window {
			m.end(k, p)
		}
	}
	out := m.ready
	m.ready = nil
	slices.SortFunc(out, func(a, b eventlog.Event) int { return a.Time.Compare(b.Time) })
	return out
}
