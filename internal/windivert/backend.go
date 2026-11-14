// Package windivert enforces the policy system-wide on Windows with the
// WinDivert 2.2 driver (https://reqrypt.org/windivert.html): every program,
// TCP and UDP (QUIC included), with the owning process known.
//
// One WinDivert handle at the network layer diverts the first packet (SYN)
// of every outgoing TCP connection, every outgoing UDP datagram except DNS
// queries, and every incoming DNS response. Being a single ordered queue, a
// DNS response is learned into the engine's DNS map and re-injected before
// the application can possibly connect to the address it carries.
//
// A new flow's packets are held while a worker asks the policy engine, so
// the receive loop never waits for a country probe. Allowed packets are
// re-injected unchanged; blocked ones are dropped and, for TCP, answered
// with a RST so the application fails fast.
//
// Programs that send everything to a local proxy (a VPN app in "system
// proxy" mode) are handled by a second handle, see proxyflows.go.
//
// The pure-Go DLL binding and Run live in windivert_windows.go; everything
// else is platform-independent and unit-tested on any OS.
package windivert

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netgate/internal/backend"
	"netgate/internal/dnsmap"
	"netgate/internal/localproxy"
	"netgate/internal/packet"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

// Name is the backend name reported in Status and flow events.
const Name = "windivert"

// Filter is the WinDivert filter of the backend's single NETWORK-layer
// handle: every outgoing TCP packet and non-DNS UDP datagram (so connections
// opened before netgate started, and connections whose verdict changes, are
// enforced too), plus incoming DNS responses. Loopback traffic (anything from this machine to itself) is
// never diverted.
const Filter = "(outbound and !loopback and (tcp or (udp and udp.DstPort != 53)))" +
	" or (inbound and !loopback and udp and udp.SrcPort == 53)"

const (
	decisionWorkers = 64   // concurrent DecideFlow calls
	jobQueueLen     = 4096 // new flows waiting for a worker
	gcInterval      = 10 * time.Second
)

type Options struct {
	Engine *policy.Engine
	Logger *slog.Logger // nil = slog.Default()
	// DLLPath is WinDivert.dll; WinDivert64.sys must be in the same
	// directory. Default: next to the executable.
	DLLPath string
	// LocalProxies lists the local proxies programs are told to use (the
	// system proxy settings), polled every few seconds; connections to
	// them are inspected. nil: none are.
	LocalProxies func() []localproxy.Proxy
}

// Backend implements backend.Backend.
type Backend struct {
	log     *slog.Logger
	dllPath string
	dns     *dnsmap.Map
	decide  func(context.Context, policy.Flow) policy.FlowVerdict
	// recheck re-evaluates a decided flow; nil = use decide.
	recheck func(context.Context, policy.Flow, bool) policy.FlowVerdict
	// ownerPID finds the process owning a local endpoint quickly enough
	// for the receive loop; process resolves the details off the loop.
	ownerPID func(proto string, local netip.AddrPort) (int, error)
	process  func(pid int) (*procinfo.Process, error)
	selfPID  int
	now      func() time.Time
	flows    *flowTable
	// lenient: nothing is enforced (paused, or no rules), so connections
	// that cannot be checked need not be cut.
	lenient func() bool

	localProxies func() []localproxy.Proxy
	proxyTable   *proxyTable // connections to local proxies, kept across handles

	active atomic.Bool
	mu     sync.Mutex
	err    string
	driver string // driver version, e.g. "2.2"
	// proxies are the local proxies being inspected, for Status.
	proxies  []string
	proxyErr string
	stats    struct {
		decided, allowed, blocked, rechecks, cut, dnsAnswers, queueDrops, sendErrors atomic.Int64
		proxyDecided, proxyBlocked, proxyReset                                       atomic.Int64
	}
}

var _ backend.Backend = (*Backend)(nil)

// New returns the backend; it does nothing until Run.
func New(o Options) *Backend {
	b := &Backend{
		log: o.Logger, dllPath: o.DLLPath, dns: dnsmap.New(),
		ownerPID: ownerPIDFunc, process: procinfo.ByPID, selfPID: os.Getpid(),
		now: time.Now, flows: newFlowTable(), localProxies: o.LocalProxies, proxyTable: newProxyTable(),
	}
	if b.log == nil {
		b.log = slog.Default()
	}
	if o.Engine != nil {
		e := o.Engine
		b.decide, b.recheck, b.dns = e.DecideFlow, e.RecheckFlow, e.DNS()
		b.lenient = e.Lenient
	}
	return b
}

func (b *Backend) Name() string { return Name }

func (b *Backend) Status() backend.Status {
	b.mu.Lock()
	st := backend.Status{Name: Name, Active: b.active.Load(), Error: b.err}
	driver, proxies, proxyErr := b.driver, b.proxies, b.proxyErr
	b.mu.Unlock()
	st.Detail = map[string]any{
		"flows_decided": b.stats.decided.Load(),
		"flows_allowed": b.stats.allowed.Load(),
		"flows_blocked": b.stats.blocked.Load(),
		"flows_tracked": b.flows.len(),
		"rechecks":      b.stats.rechecks.Load(),
		"flows_cut":     b.stats.cut.Load(), // open connections blocked after a re-check
		"dns_answers":   b.stats.dnsAnswers.Load(),
		"queue_drops":   b.stats.queueDrops.Load(),
		"send_errors":   b.stats.sendErrors.Load(),
	}
	if driver != "" {
		st.Detail["driver_version"] = driver
	}
	if len(proxies) > 0 {
		st.Detail["local_proxies"] = strings.Join(proxies, ", ")
		st.Detail["proxied_decided"] = b.stats.proxyDecided.Load()
		st.Detail["proxied_blocked"] = b.stats.proxyBlocked.Load()
		st.Detail["proxied_reset"] = b.stats.proxyReset.Load() // connections opened before they could be checked
		st.Detail["proxied_tracked"] = b.proxyTable.len()
	}
	if proxyErr != "" {
		st.Detail["local_proxy_error"] = proxyErr
	}
	return st
}

// fail records err for Status and returns it.
func (b *Backend) fail(err error) error {
	b.mu.Lock()
	b.err = err.Error()
	b.mu.Unlock()
	return err
}

// handle is an open WinDivert handle (faked in tests).
type handle interface {
	// Recv blocks for the next packet; ErrShutdown once the handle is shut
	// down and drained.
	Recv(buf []byte, addr *Address) (int, error)
	Send(pkt []byte, addr *Address) error
}

var (
	// ErrShutdown: WinDivertRecv found the handle shut down and drained
	// (ERROR_NO_DATA), or the handle is closed.
	ErrShutdown = errors.New("windivert: handle shut down")
	// ErrTruncated: the packet was larger than the buffer (ERROR_INSUFFICIENT_BUFFER).
	ErrTruncated = errors.New("windivert: packet larger than the receive buffer")
)

// job is a flow waiting for a verdict or a re-check.
type job struct {
	key        flowKey
	pid        int  // 0 if unknown
	recheck    bool // re-evaluate a decided flow
	wasAllowed bool // its current verdict
}

// serve processes packets from h until it is shut down, then waits for the
// decision workers. When ctx is cancelled enforcement stops: everything
// still arriving or pending is re-injected.
func (b *Backend) serve(ctx context.Context, h handle) error {
	jobs := make(chan job, jobQueueLen)
	var wg sync.WaitGroup
	for range decisionWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				b.decideFlow(ctx, h, j)
			}
		}()
	}
	err := b.receive(ctx, h, jobs)
	close(jobs)
	wg.Wait()
	return err
}

func (b *Backend) receive(ctx context.Context, h handle, jobs chan<- job) error {
	buf := make([]byte, MTUMax)
	var addr Address
	lastGC := b.now()
	for {
		n, err := h.Recv(buf, &addr)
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
			b.send(h, pkt, &addr)
			continue
		}
		now := b.now()
		b.handlePacket(h, jobs, pkt, &addr, now)
		if now.Sub(lastGC) >= gcInterval {
			b.flows.gc(now)
			lastGC = now
		}
	}
}

func (b *Backend) handlePacket(h handle, jobs chan<- job, pkt []byte, addr *Address, now time.Time) {
	p, err := packet.Parse(pkt)
	if err != nil || (p.Proto != packet.ProtoTCP && p.Proto != packet.ProtoUDP) {
		b.send(h, pkt, addr) // not something the filter should have matched
		return
	}
	if !addr.Outbound() {
		b.learnDNS(p.Payload)
		b.send(h, pkt, addr)
		return
	}
	if isLocal(p.Dst.Addr()) {
		b.send(h, pkt, addr)
		return
	}
	k := flowKey{proto: uint8(p.Proto), src: p.Src, dst: p.Dst}
	v := b.flows.packet(k, pkt, addr, now)
	if v.recheck {
		allowed := v.act == actPass
		if v.pid != 0 && v.pid == b.selfPID {
			b.flows.rechecked(k, allowed, now) // netgate's own flows stay allowed
		} else {
			select {
			case jobs <- job{key: k, pid: v.pid, recheck: true, wasAllowed: allowed}:
			default: // busy: keep the verdict, try again later
				b.flows.rechecked(k, allowed, now)
			}
		}
	}
	switch v.act {
	case actPass:
		b.send(h, pkt, addr)
	case actReset:
		b.reset(h, pkt, addr)
	case actOverflow:
		b.stats.queueDrops.Add(1)
	case actDecide:
		pid := 0
		if b.ownerPID != nil {
			id, err := b.ownerPID(k.protoName(), p.Src)
			if err == nil {
				pid = id
			} else {
				b.log.Debug("windivert: owner lookup failed", "proto", k.protoName(), "local", p.Src, "err", err)
			}
		}
		// netgate's own traffic (egress probes, geo downloads) must never
		// wait for a decision that may itself depend on it.
		if pid != 0 && pid == b.selfPID {
			b.release(h, b.flows.settle(k, true, pid, now))
			return
		}
		select {
		case jobs <- job{key: k, pid: pid}:
		default:
			b.flows.forget(k)
			b.stats.queueDrops.Add(1)
		}
	}
}

// decideFlow runs on a worker: it asks the engine and applies the verdict.
func (b *Backend) decideFlow(ctx context.Context, h handle, j job) {
	if ctx.Err() == nil {
		var proc *procinfo.Process
		if j.pid != 0 && b.process != nil {
			var err error
			if proc, err = b.process(j.pid); err != nil {
				b.log.Debug("windivert: process lookup failed", "pid", j.pid, "err", err)
			}
		}
		f := policy.Flow{Backend: Name, Proto: j.key.protoName(), Src: j.key.src, Dst: j.key.dst, Process: proc}
		if j.recheck {
			var v policy.FlowVerdict
			if b.recheck != nil {
				v = b.recheck(ctx, f, j.wasAllowed)
			} else {
				v = b.decide(ctx, f)
			}
			if ctx.Err() == nil {
				b.stats.rechecks.Add(1)
				if b.flows.rechecked(j.key, v.Allow, b.now()) {
					b.stats.cut.Add(1) // its next packet gets a RST
				}
			}
			return
		}
		v := b.decide(ctx, f)
		if ctx.Err() == nil {
			b.apply(h, j.key, v.Allow, j.pid)
			return
		}
	}
	// Stopping: the verdict may be an artefact of the cancelled context,
	// and enforcement ends anyway.
	b.release(h, b.flows.forget(j.key))
}

func (b *Backend) apply(h handle, k flowKey, allow bool, pid int) {
	pkts := b.flows.settle(k, allow, pid, b.now())
	b.stats.decided.Add(1)
	if allow {
		b.stats.allowed.Add(1)
		b.release(h, pkts)
		return
	}
	b.stats.blocked.Add(1)
	if k.proto == packet.ProtoTCP && len(pkts) > 0 {
		b.reset(h, pkts[0].data, &pkts[0].addr)
	}
}

func (b *Backend) release(h handle, pkts []held) {
	for i := range pkts {
		b.send(h, pkts[i].data, &pkts[i].addr)
	}
}

// reset answers an outbound TCP packet (SYN or mid-connection) with an
// inbound RST on the same interface, so the application fails at once.
func (b *Backend) reset(h handle, pkt []byte, addr *Address) {
	rst, err := buildRST(pkt)
	if err != nil {
		b.log.Debug("windivert: cannot build RST", "err", err)
		return
	}
	a := *addr // keeps Network.IfIdx/SubIfIdx: required for inbound injection
	a.SetOutbound(false)
	a.SetLoopback(false)
	a.SetImpostor(false)
	a.SetIPChecksum(!a.IPv6())
	a.SetTCPChecksum(true)
	a.SetUDPChecksum(false)
	b.send(h, rst, &a)
}

func (b *Backend) learnDNS(payload []byte) {
	answers, err := packet.ParseDNSResponse(payload)
	if err != nil {
		return
	}
	for _, a := range answers {
		b.dns.Add(a.Name, a.IPs, a.TTL)
	}
	b.stats.dnsAnswers.Add(int64(len(answers)))
}

func (b *Backend) send(h handle, pkt []byte, addr *Address) {
	if err := h.Send(pkt, addr); err != nil {
		b.stats.sendErrors.Add(1)
		b.log.Debug("windivert: send failed", "err", err)
	}
}

// isLocal reports destinations that never leave through the uplink.
func isLocal(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
		ip.IsUnspecified() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
