package windivert

import (
	"net/netip"
	"sync"
	"time"

	"netgate/internal/packet"
)

const (
	tcpVerdictTTL = 30 * time.Second // SYN retransmits and port reuse
	udpIdleTTL    = 60 * time.Second // refreshed by every packet
	maxHeldUDP    = 32               // packets kept per pending UDP flow
	maxFlows      = 65536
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
	state   flowState
	held    []held
	expires time.Time // unused while pending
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

// flowTable remembers per-5-tuple verdicts and holds packets of flows whose
// verdict is pending. TCP flows are only ever seen as SYNs, so a pending
// TCP flow keeps its first SYN and drops retransmits; a pending UDP flow
// keeps up to maxHeldUDP datagrams.
type flowTable struct {
	mu    sync.Mutex
	flows map[flowKey]*flow
}

func newFlowTable() *flowTable { return &flowTable{flows: map[flowKey]*flow{}} }

// packet classifies one captured outbound packet. data is copied if held.
func (t *flowTable) packet(k flowKey, data []byte, addr *Address, now time.Time) action {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f != nil && f.state != statePending && !now.Before(f.expires) {
		delete(t.flows, k)
		f = nil
	}
	if f == nil {
		if len(t.flows) >= maxFlows {
			t.gcLocked(now)
			if len(t.flows) >= maxFlows {
				return actOverflow
			}
		}
		t.flows[k] = &flow{held: []held{{data: clone(data), addr: *addr}}}
		return actDecide
	}
	switch f.state {
	case statePending:
		if k.proto == packet.ProtoTCP {
			return actDrop
		}
		if len(f.held) >= maxHeldUDP {
			return actOverflow
		}
		f.held = append(f.held, held{data: clone(data), addr: *addr})
		return actHeld
	case stateAllowed:
		if k.proto == packet.ProtoUDP {
			f.expires = now.Add(udpIdleTTL)
		}
		return actPass
	default:
		if k.proto == packet.ProtoTCP {
			return actReset
		}
		f.expires = now.Add(udpIdleTTL)
		return actDrop
	}
}

// settle stores the verdict of a pending flow and returns its held packets
// (nil if the flow is not pending).
func (t *flowTable) settle(k flowKey, allow bool, now time.Time) []held {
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
	f.expires = now.Add(tcpVerdictTTL)
	if k.proto == packet.ProtoUDP {
		f.expires = now.Add(udpIdleTTL)
	}
	h := f.held
	f.held = nil
	return h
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

// gc drops expired verdicts.
func (t *flowTable) gc(now time.Time) {
	t.mu.Lock()
	t.gcLocked(now)
	t.mu.Unlock()
}

func (t *flowTable) gcLocked(now time.Time) {
	for k, f := range t.flows {
		if f.state != statePending && !now.Before(f.expires) {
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
