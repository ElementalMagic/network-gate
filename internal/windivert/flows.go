package windivert

import (
	"net/netip"
	"sync"
	"time"

	"netgate/internal/packet"
)

const (
	// recheckEvery: decided flows are re-evaluated this often while they are
	// active, so an open connection is cut when the VPN changes country.
	recheckEvery = 10 * time.Second
	idleTTL      = 2 * time.Minute // decided flows without packets are forgotten
	maxHeldUDP   = 32              // packets kept per pending UDP flow
	maxFlows     = 65536
)

type flowKey struct {
	proto    uint8 // packet.ProtoTCP or packet.ProtoUDP
	src, dst netip.AddrPort
}

func (k flowKey) protoName() string {
	if k.proto == packet.ProtoTCP {
		return "tcp"
	}
	return "udp"
}

// held is a captured packet waiting for its flow's verdict.
type held struct {
	data []byte
	addr Address
}

type flowState uint8

const (
	statePending flowState = iota
	stateAllowed
	stateBlocked
)

type flow struct {
	state      flowState
	held       []held
	pid        int       // owner, 0 if unknown
	lastSeen   time.Time // last packet
	checkAt    time.Time // next re-evaluation of a decided flow
	rechecking bool      // a re-evaluation is in flight
}

// action tells the receive loop what to do with a captured packet.
type action uint8

const (
	actDecide   action = iota // first packet of a new flow, now held: schedule a decision
	actHeld                   // flow pending, packet held
	actPass                   // re-inject now
	actDrop                   // drop silently
	actReset                  // drop and reset the connection (blocked TCP)
	actOverflow               // dropped because a limit was hit
)

// verdict is the flow table's answer for one packet.
type verdict struct {
	act action
	// recheck: the flow's verdict is due for re-evaluation. The packet is
	// still handled by the current verdict (no added latency); the caller
	// must schedule a re-check and report it with rechecked.
	recheck bool
	pid     int
}

// flowTable remembers per-5-tuple verdicts and holds packets of flows whose
// verdict is pending. Every outbound TCP packet is seen, so connections that
// existed before netgate started are decided on their next packet. A pending
// TCP flow keeps its first packet and drops the rest (TCP retransmits them);
// a pending UDP flow keeps up to maxHeldUDP datagrams.
type flowTable struct {
	mu    sync.Mutex
	flows map[flowKey]*flow
}

func newFlowTable() *flowTable { return &flowTable{flows: map[flowKey]*flow{}} }

// packet classifies one captured outbound packet. data is copied if held.
func (t *flowTable) packet(k flowKey, data []byte, addr *Address, now time.Time) verdict {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f != nil && f.state != statePending && now.Sub(f.lastSeen) >= idleTTL {
		delete(t.flows, k)
		f = nil
	}
	if f == nil {
		if len(t.flows) >= maxFlows {
			t.gcLocked(now)
			if len(t.flows) >= maxFlows {
				return verdict{act: actOverflow}
			}
		}
		t.flows[k] = &flow{held: []held{{data: clone(data), addr: *addr}}, lastSeen: now}
		return verdict{act: actDecide}
	}
	f.lastSeen = now
	v := verdict{pid: f.pid}
	if f.state != statePending && !f.rechecking && !now.Before(f.checkAt) {
		f.rechecking = true
		v.recheck = true
	}
	switch f.state {
	case statePending:
		if k.proto == packet.ProtoTCP {
			v.act = actDrop
		} else if len(f.held) >= maxHeldUDP {
			v.act = actOverflow
		} else {
			f.held = append(f.held, held{data: clone(data), addr: *addr})
			v.act = actHeld
		}
	case stateAllowed:
		v.act = actPass
	default:
		v.act = actDrop
		if k.proto == packet.ProtoTCP {
			v.act = actReset
		}
	}
	return v
}

// settle stores the verdict of a pending flow and returns its held packets
// (nil if the flow is not pending).
func (t *flowTable) settle(k flowKey, allow bool, pid int, now time.Time) []held {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f == nil || f.state != statePending {
		return nil
	}
	f.state = stateBlocked
	if allow {
		f.state = stateAllowed
	}
	f.pid = pid
	f.lastSeen = now
	f.checkAt = now.Add(recheckEvery)
	h := f.held
	f.held = nil
	return h
}

// rechecked stores the result of a re-evaluation and reports whether the
// flow went from allowed to blocked.
func (t *flowTable) rechecked(k flowKey, allow bool, now time.Time) (nowBlocked bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f == nil || f.state == statePending {
		return false
	}
	f.rechecking = false
	f.checkAt = now.Add(recheckEvery)
	was := f.state
	f.state = stateBlocked
	if allow {
		f.state = stateAllowed
	}
	return was == stateAllowed && !allow
}

// forget removes a pending flow and returns its held packets.
func (t *flowTable) forget(k flowKey) []held {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f == nil || f.state != statePending {
		return nil
	}
	delete(t.flows, k)
	return f.held
}

// gc drops idle decided flows.
func (t *flowTable) gc(now time.Time) {
	t.mu.Lock()
	t.gcLocked(now)
	t.mu.Unlock()
}

func (t *flowTable) gcLocked(now time.Time) {
	for k, f := range t.flows {
		if f.state != statePending && now.Sub(f.lastSeen) >= idleTTL {
			delete(t.flows, k)
		}
	}
}

func (t *flowTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }
