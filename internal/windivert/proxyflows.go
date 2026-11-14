package windivert

// Local proxies. A VPN app in "system proxy" mode (Happ, v2rayN, Clash…)
// points the system proxy settings at its own port on 127.0.0.1; browsers
// then send every connection there, and on the wire there is nothing to
// check: loopback traffic to that port, and the app's encrypted tunnel to
// its VPN server. So netgate opens a second WinDivert handle for outbound
// loopback TCP to those ports, reads the destination from the first bytes a
// program sends (HTTP CONNECT, SOCKS) and decides it like any connection —
// the country being the one the proxy's exit shows. The request is held
// while the policy decides; a blocked connection is reset at both ends
// before the proxy ever sees the request.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"netgate/internal/packet"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

const (
	proxyWorkers = 32
	// proxyIdleTTL: proxied connections (long-lived browser tunnels) are
	// remembered this long without packets. One forgotten while still open
	// cannot be checked any more and is reset on its next packet.
	proxyIdleTTL = 30 * time.Minute
	// proxyClosingTTL: a connection the program has closed is remembered
	// this long, so its last ACKs are not mistaken for an unknown one.
	proxyClosingTTL = 2 * time.Minute
)

// proxyFilter diverts what programs send to the local proxies on these ports.
func proxyFilter(ports []uint16) string {
	conds := make([]string, len(ports))
	for i, p := range ports {
		conds[i] = "tcp.DstPort == " + strconv.Itoa(int(p))
	}
	return "outbound and loopback and tcp and (" + strings.Join(conds, " or ") + ")"
}

// proxySession is one WinDivert handle for a set of local proxy ports. The
// table outlives it: when the ports change and the handle is replaced, the
// connections already followed stay known (and are not reset).
type proxySession struct {
	h     handle
	ports []uint16
	table *proxyTable
}

func newProxySession(h handle, ports []uint16, table *proxyTable) *proxySession {
	return &proxySession{h: h, ports: ports, table: table}
}

type proxyJob struct {
	key        flowKey
	id         uint64 // the connection's identity in the table
	pid        int
	req        proxyReq
	recheck    bool
	wasAllowed bool
}

// viaURL is the proxy's URL for probing its exit, in the protocol the
// program spoke to it.
func viaURL(proxy netip.AddrPort, r proxyReq) string {
	return r.scheme() + "://" + proxy.String()
}

// serveProxy processes packets from one proxy handle until it is shut down.
func (b *Backend) serveProxy(ctx context.Context, s *proxySession) error {
	jobs := make(chan proxyJob, jobQueueLen)
	var wg sync.WaitGroup
	for range proxyWorkers {
		wg.Go(func() {
			for j := range jobs {
				b.decideProxy(ctx, s, j)
			}
		})
	}
	err := b.receiveProxy(ctx, s, jobs)
	close(jobs)
	wg.Wait()
	b.release(s.h, s.table.drain()) // never strand a held request
	return err
}

func (b *Backend) receiveProxy(ctx context.Context, s *proxySession, jobs chan<- proxyJob) error {
	buf := make([]byte, MTUMax)
	var addr Address
	lastGC := b.now()
	for {
		n, err := s.h.Recv(buf, &addr)
		switch {
		case err == nil:
		case errors.Is(err, ErrShutdown):
			return nil
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrTruncated):
			b.stats.queueDrops.Add(1)
			continue
		default:
			return err
		}
		pkt := buf[:n]
		if ctx.Err() != nil {
			b.send(s.h, pkt, &addr)
			continue
		}
		now := b.now()
		b.handleProxyPacket(s, jobs, pkt, &addr, now)
		if now.Sub(lastGC) >= gcInterval {
			s.table.gc(now)
			lastGC = now
		}
	}
}

func (b *Backend) handleProxyPacket(s *proxySession, jobs chan<- proxyJob, pkt []byte, addr *Address, now time.Time) {
	pkt = trimIP(pkt)
	p, err := packet.Parse(pkt)
	if err != nil || p.Proto != packet.ProtoTCP || !slices.Contains(s.ports, p.Dst.Port()) || len(pkt) < p.HeaderLen+20 {
		b.send(s.h, pkt, addr)
		return
	}
	k := flowKey{proto: packet.ProtoTCP, src: p.Src, dst: p.Dst}
	in := proxyPacket{
		flags:   p.TCPFlags,
		seq:     binary.BigEndian.Uint32(pkt[p.HeaderLen+4:]),
		payload: p.Payload,
		data:    pkt,
		addr:    addr,
	}
	if in.flags&packet.FlagRST == 0 && !s.table.has(k) {
		in.pid = b.lookupOwner(p.Src)
		if in.pid != 0 && in.pid == b.selfPID {
			// netgate's own probes through the proxy: never wait on itself.
			s.table.passthrough(k, now)
			b.send(s.h, pkt, addr)
			return
		}
	}
	lenient := b.lenient != nil && b.lenient()
	v := s.table.packet(k, in, now, lenient)
	if v.recheck {
		select {
		case jobs <- proxyJob{key: k, id: v.id, pid: v.pid, req: v.req, recheck: true, wasAllowed: true}:
		default: // busy: keep the verdict, try again later
			s.table.rechecked(k, v.id, true, now)
		}
	}
	switch v.act {
	case pxPass:
		b.send(s.h, pkt, addr)
	case pxReset:
		if v.unknown {
			b.stats.proxyReset.Add(1)
		}
		b.resetBoth(s.h, pkt, addr)
	case pxDecide:
		pid := v.pid
		if pid == 0 {
			pid = b.lookupOwner(p.Src)
		}
		if pid != 0 && pid == b.selfPID { // netgate's own, recognised late
			b.release(s.h, s.table.forget(k, v.id))
			return
		}
		select {
		case jobs <- proxyJob{key: k, id: v.id, pid: pid, req: v.req}:
		default:
			// Overloaded: forget the request unseen. TCP resends it,
			// and it is decided then.
			b.stats.queueDrops.Add(1)
			s.table.drop(k, v.id)
		}
	}
}

func (b *Backend) lookupOwner(local netip.AddrPort) int {
	if b.ownerPID == nil {
		return 0
	}
	pid, err := b.ownerPID("tcp", local)
	if err != nil {
		b.log.Debug("windivert: owner lookup failed", "proto", "tcp", "local", local, "err", err)
		return 0
	}
	return pid
}

// decideProxy runs on a worker: it asks the engine about a proxied request
// and applies the verdict.
func (b *Backend) decideProxy(ctx context.Context, s *proxySession, j proxyJob) {
	if ctx.Err() == nil {
		var proc *procinfo.Process
		if j.pid != 0 && b.process != nil {
			var err error
			if proc, err = b.process(j.pid); err != nil {
				b.log.Debug("windivert: process lookup failed", "pid", j.pid, "err", err)
			}
		}
		f := policy.Flow{
			Backend: Name, Proto: "tcp", Src: j.key.src, Dst: j.key.dst, Process: proc,
			Via: viaURL(j.key.dst, j.req), Host: j.req.host, Port: j.req.port, ProxyProto: j.req.proto,
		}
		if j.recheck {
			var v policy.FlowVerdict
			if b.recheck != nil {
				v = b.recheck(ctx, f, j.wasAllowed)
			} else {
				v = b.decide(ctx, f)
			}
			if ctx.Err() == nil {
				b.stats.rechecks.Add(1)
				if s.table.rechecked(j.key, j.id, v.Allow, b.now()) {
					b.stats.cut.Add(1) // its next packet resets it
				}
			}
			return
		}
		v := b.decide(ctx, f)
		if ctx.Err() == nil {
			pkts := s.table.settle(j.key, j.id, v.Allow, b.now())
			b.stats.proxyDecided.Add(1)
			if v.Allow {
				b.release(s.h, pkts)
			} else {
				b.stats.proxyBlocked.Add(1)
				for i := range pkts[:min(len(pkts), 1)] {
					b.resetBoth(s.h, pkts[i].data, &pkts[i].addr)
				}
			}
			return
		}
	}
	b.release(s.h, s.table.forget(j.key, j.id))
}

// resetBoth tears down a loopback connection to a proxy at both ends, as if
// the packet (which is dropped) had been a reset: the proxy forgets the
// connection before it acts on anything, and the program gets
// "connection reset" at once. Loopback packets are injected outbound; the
// stack loops them back to the socket they are addressed to.
func (b *Backend) resetBoth(h handle, pkt []byte, addr *Address) {
	a := *addr
	a.SetOutbound(true)
	a.SetLoopback(true)
	a.SetImpostor(false)
	a.SetIPChecksum(!a.IPv6())
	a.SetTCPChecksum(true)
	a.SetUDPChecksum(false)
	if rst, err := buildRSTForward(pkt); err == nil {
		b.send(h, rst, &a) // program → proxy
	} else {
		b.log.Debug("windivert: cannot build RST for the proxy", "err", err)
	}
	if rst, err := buildRST(pkt); err == nil {
		b.send(h, rst, &a) // proxy → program
	} else {
		b.log.Debug("windivert: cannot build RST for the program", "err", err)
	}
}

// proxyPacket is what the table needs to know about one captured packet.
type proxyPacket struct {
	flags   uint8
	seq     uint32
	payload []byte
	data    []byte
	addr    *Address
	pid     int // owner, if looked up
}

func (p proxyPacket) syn() bool { return p.flags&packet.FlagSYN != 0 && p.flags&packet.FlagACK == 0 }
func (p proxyPacket) rst() bool { return p.flags&packet.FlagRST != 0 }
func (p proxyPacket) fin() bool { return p.flags&packet.FlagFIN != 0 }
func (p proxyPacket) ack() bool { return p.flags&packet.FlagACK != 0 }

type proxyState uint8

const (
	pxAwaiting    proxyState = iota // reading the request
	pxPending                       // request held, verdict pending
	pxAllowed                       // relayed; re-checked periodically
	pxBlocked                       // reset at both ends
	pxPassthrough                   // not checked: netgate's own, or not a proxy protocol
)

type proxyFlow struct {
	id         uint64 // identity: a reused port is another connection
	state      proxyState
	closing    bool   // the program sent FIN or RST
	buf        []byte // request bytes so far (pxAwaiting)
	nextSeq    uint32 // next sequence number expected from the program
	seqKnown   bool
	held       []held // the packet that completed the request (pxPending)
	pid        int
	req        proxyReq
	lastSeen   time.Time
	checkAt    time.Time
	rechecking bool
}

func (f *proxyFlow) expired(now time.Time) bool {
	ttl := proxyIdleTTL
	if f.closing {
		ttl = proxyClosingTTL
	}
	return f.state != pxPending && now.Sub(f.lastSeen) >= ttl
}

type proxyAction uint8

const (
	pxPass   proxyAction = iota
	pxDrop               // drop silently (TCP resends it)
	pxDecide             // the request is held: schedule a decision
	pxReset              // drop and reset both ends
)

type proxyVerdict struct {
	act     proxyAction
	recheck bool // a re-check is due (the packet passes meanwhile)
	unknown bool // pxReset of a connection whose destination was never seen
	id      uint64
	pid     int
	req     proxyReq
}

// proxyTable follows connections to local proxies from the handshake to the
// request and remembers the verdicts.
type proxyTable struct {
	mu     sync.Mutex
	flows  map[flowKey]*proxyFlow
	nextID uint64
}

func newProxyTable() *proxyTable { return &proxyTable{flows: map[flowKey]*proxyFlow{}} }

func (t *proxyTable) has(k flowKey) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.flows[k]
	return ok
}

func (t *proxyTable) addLocked(k flowKey, state proxyState, pid int, now time.Time) *proxyFlow {
	t.nextID++
	f := &proxyFlow{id: t.nextID, state: state, pid: pid, lastSeen: now}
	t.flows[k] = f
	return f
}

// passthrough marks a connection as not checked.
func (t *proxyTable) passthrough(k flowKey, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.addLocked(k, pxPassthrough, 0, now)
}

// packet classifies one packet a program sent to a proxy. data is copied if
// held.
func (t *proxyTable) packet(k flowKey, in proxyPacket, now time.Time, lenient bool) proxyVerdict {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.flows[k]
	if f != nil && f.expired(now) {
		delete(t.flows, k)
		f = nil
	}
	if in.syn() {
		if f != nil && f.state == pxPending {
			return proxyVerdict{act: pxDrop} // never replace a held request
		}
		if len(t.flows) >= maxFlows {
			t.gcLocked(now)
			if len(t.flows) >= maxFlows {
				return proxyVerdict{act: pxPass}
			}
		}
		// A new connection (or a reused port: start over).
		f = t.addLocked(k, pxAwaiting, in.pid, now)
		f.nextSeq, f.seqKnown = in.seq+1, true
		if len(in.payload) == 0 {
			return proxyVerdict{act: pxPass, id: f.id}
		}
		in.seq++ // TCP Fast Open: the request rides on the SYN
		return t.awaitingLocked(k, f, in)
	}
	if f == nil {
		if in.rst() || !in.ack() {
			return proxyVerdict{act: pxPass}
		}
		if len(in.payload) == 0 {
			if in.fin() || lenient {
				return proxyVerdict{act: pxPass}
			}
		} else if _, st := parseProxyRequest(in.payload); st != parseNotProxy {
			// The handshake was missed, but this is the request: follow it.
			f = t.addLocked(k, pxAwaiting, in.pid, now)
			return t.awaitingLocked(k, f, in)
		}
		if lenient {
			return proxyVerdict{act: pxPass}
		}
		// A connection opened before netgate watched this port (or idle
		// too long): its destination can no longer be learned, so it is
		// reset and the program reconnects through a checked connection.
		return proxyVerdict{act: pxReset, unknown: true}
	}
	f.lastSeen = now
	v := proxyVerdict{act: pxPass, id: f.id, pid: f.pid, req: f.req}
	switch f.state {
	case pxAwaiting:
		return t.awaitingLocked(k, f, in)
	case pxPending:
		if len(in.payload) > 0 {
			v.act = pxDrop // the held request again, or data after it
		}
	case pxAllowed:
		if in.rst() {
			f.closing = true
			break
		}
		if f.req.proto == "http" && len(in.payload) > 0 && !f.closing {
			// Plain HTTP through a proxy: one connection may carry
			// requests for several sites, each is decided.
			if req, st := parseProxyRequest(in.payload); st == parseDone && req.proto == "http" &&
				(req.host != f.req.host || req.port != f.req.port) {
				t.nextID++
				f.id, f.state, f.req, f.rechecking = t.nextID, pxPending, req, false
				f.held = []held{{data: clone(in.data), addr: *in.addr}}
				return proxyVerdict{act: pxDecide, id: f.id, pid: f.pid, req: req}
			}
		}
		if in.fin() {
			f.closing = true
		}
		if !f.closing && !f.rechecking && !now.Before(f.checkAt) {
			f.rechecking, v.recheck = true, true
		}
	case pxBlocked:
		switch {
		case in.rst():
			f.closing = true
			v.act = pxDrop
		case !in.ack():
			v.act = pxDrop
		default:
			v.act = pxReset
		}
	case pxPassthrough:
		if in.fin() || in.rst() {
			f.closing = true
		}
	}
	return v
}

// awaitingLocked reads the request of a connection in pxAwaiting.
func (t *proxyTable) awaitingLocked(k flowKey, f *proxyFlow, in proxyPacket) proxyVerdict {
	v := proxyVerdict{act: pxPass, id: f.id, pid: f.pid}
	if in.rst() {
		delete(t.flows, k)
		return v
	}
	if len(in.payload) > 0 {
		if !f.seqKnown {
			f.nextSeq, f.seqKnown = in.seq, true
		}
		data := in.payload
		if ahead := in.seq - f.nextSeq; ahead != 0 {
			if int32(ahead) > 0 {
				v.act = pxDrop // an earlier segment is missing: TCP resends both
				return v
			}
			// (Partly) a retransmission of data already passed on.
			if back := f.nextSeq - in.seq; back < uint32(len(data)) {
				data = data[back:]
			} else {
				data = nil
			}
		}
		if len(data) > 0 {
			f.buf = append(f.buf, data...)
			f.nextSeq += uint32(len(data))
			req, st := parseProxyRequest(f.buf)
			switch {
			case st == parseDone:
				f.state, f.req, f.buf = pxPending, req, nil
				f.held = []held{{data: clone(in.data), addr: *in.addr}}
				f.closing = f.closing || in.fin()
				return proxyVerdict{act: pxDecide, id: f.id, pid: f.pid, req: req}
			case st == parseNotProxy || len(f.buf) > maxRequestPrefix:
				f.state, f.buf = pxPassthrough, nil
			}
		}
	}
	if in.fin() {
		f.closing = true
		if f.state == pxAwaiting {
			f.state, f.buf = pxPassthrough, nil // closed before any request
		}
	}
	return v
}

// lookupLocked returns the connection k if it is still the one with id.
func (t *proxyTable) lookupLocked(k flowKey, id uint64) *proxyFlow {
	if f := t.flows[k]; f != nil && f.id == id {
		return f
	}
	return nil
}

// settle stores the verdict of a pending connection and returns its held
// request (nil if it is not pending).
func (t *proxyTable) settle(k flowKey, id uint64, allow bool, now time.Time) []held {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.lookupLocked(k, id)
	if f == nil || f.state != pxPending {
		return nil
	}
	f.state = pxBlocked
	if allow {
		f.state = pxAllowed
	}
	f.lastSeen, f.checkAt = now, now.Add(recheckEvery)
	h := f.held
	f.held = nil
	return h
}

// rechecked stores a re-evaluation and reports whether the connection went
// from allowed to blocked.
func (t *proxyTable) rechecked(k flowKey, id uint64, allow bool, now time.Time) (nowBlocked bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.lookupLocked(k, id)
	if f == nil || (f.state != pxAllowed && f.state != pxBlocked) {
		return false
	}
	f.rechecking = false
	f.checkAt = now.Add(recheckEvery)
	was := f.state
	f.state = pxBlocked
	if allow {
		f.state = pxAllowed
	}
	return was == pxAllowed && !allow
}

// forget gives up checking a pending connection and returns its held
// request, to be let through.
func (t *proxyTable) forget(k flowKey, id uint64) []held {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := t.lookupLocked(k, id)
	if f == nil || f.state != pxPending {
		return nil
	}
	f.state = pxPassthrough
	h := f.held
	f.held = nil
	return h
}

// drop forgets a pending connection and its held request, as if neither had
// been seen.
func (t *proxyTable) drop(k flowKey, id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if f := t.lookupLocked(k, id); f != nil && f.state == pxPending {
		delete(t.flows, k)
	}
}

// drain lets every held request go unchecked (the handle is going away).
func (t *proxyTable) drain() []held {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []held
	for _, f := range t.flows {
		if f.state == pxPending {
			out = append(out, f.held...)
			f.held, f.state = nil, pxPassthrough
		}
	}
	return out
}

func (t *proxyTable) gc(now time.Time) {
	t.mu.Lock()
	t.gcLocked(now)
	t.mu.Unlock()
}

func (t *proxyTable) gcLocked(now time.Time) {
	for k, f := range t.flows {
		if f.expired(now) {
			delete(t.flows, k)
		}
	}
}

func (t *proxyTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.flows)
}

// proxyPorts returns the sorted, distinct ports of the proxies, without
// excluded addresses (netgate's own proxy).
func proxyPorts(addrs []netip.AddrPort, exclude func(netip.AddrPort) bool) []uint16 {
	var ports []uint16
	for _, a := range addrs {
		if exclude != nil && exclude(a) {
			continue
		}
		if !slices.Contains(ports, a.Port()) {
			ports = append(ports, a.Port())
		}
	}
	slices.Sort(ports)
	return ports
}

func fmtPorts(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = fmt.Sprint(p)
	}
	return strings.Join(s, ",")
}
