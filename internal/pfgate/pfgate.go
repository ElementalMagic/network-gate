// Package pfgate enforces netgate's rules system-wide on macOS with pf, so
// every program and protocol (TCP, UDP, QUIC) is covered without any Apple
// signing or entitlements.
//
// Every enforced rule gets a pf table of watched addresses: its static
// IP/CIDR entries plus the addresses its domains resolve to. Traffic to a
// "check" rule's table may leave only through interfaces whose public IP is
// in an allowed country; every other interface, including one that has not
// been probed yet, is blocked by construction. DNS answers are sniffed with
// BPF on every interface (VPN tunnels included), so the tables follow
// whatever resolver the system uses, and blocked packets are read back from
// pflog0 and written to the event log.
package pfgate

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"netgate/internal/backend"
	"netgate/internal/policy"
	"netgate/internal/rules"
)

const defaultAnchor = "com.apple/netgate"

var errBackendStopped = errors.New("pf: backend is not running")

type Options struct {
	Engine *policy.Engine
	Logger *slog.Logger // nil = slog.Default()
	Anchor string       // default "com.apple/netgate"
	// DryRun computes and logs the ruleset and table contents but never runs
	// pfctl and never opens /dev/bpf.
	DryRun bool
	// Redirect sends user TCP of rules limited to apps to netgate's relay.
	// Port 0: such rules are left to the proxy and the jail.
	Redirect Redirect
}

type revokeKind uint8

const (
	revokeZone revokeKind = iota
	revokePower
	revokeRoute
)

type revokeRequest struct {
	ctx    context.Context
	kind   revokeKind
	asleep bool
	iface  string
	family int
	done   chan error
}

type Backend struct {
	opts   Options
	eng    *policy.Engine
	log    *slog.Logger
	anchor string
	reload chan struct{}
	urgent chan struct{}
	zone   chan struct{}

	priorityMu sync.Mutex
	running    bool
	pending    []revokeRequest
	interrupt  context.CancelFunc

	subscribe sync.Once
	sink      atomic.Pointer[dnsSink] // the running session's DNS receiver

	mu sync.Mutex
	st status
}

var _ backend.Backend = (*Backend)(nil)

// New returns a pf backend. It can be created on any OS; Run fails outside macOS.
func New(o Options) *Backend {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	anchor := o.Anchor
	if anchor == "" {
		anchor = defaultAnchor
	}
	return &Backend{opts: o, eng: o.Engine, log: log, anchor: anchor, reload: make(chan struct{}, 1), urgent: make(chan struct{}, 1), zone: make(chan struct{}, 1)}
}

func (b *Backend) Name() string { return "pf" }

// Reload tells a running backend that the configuration changed. It never blocks.
func (b *Backend) Reload() {
	select {
	case b.reload <- struct{}{}:
	default:
	}
}

// TimezoneGateChanged requests an immediate rewrite using current gate state.
func (b *Backend) TimezoneGateChanged() {
	select {
	case b.zone <- struct{}{}:
	default:
	}
}

// PowerChange withdraws check permissions before starting wake recovery.
func (b *Backend) PowerChange(ctx context.Context, asleep bool) error {
	return b.revoke(revokeRequest{ctx: ctx, kind: revokePower, asleep: asleep})
}

// CloseTimezoneGate waits for the closed ruleset to be installed. The caller
// keeps the gate closed until it has finished changing the system zone.
func (b *Backend) CloseTimezoneGate(ctx context.Context) error {
	return b.revoke(revokeRequest{ctx: ctx, kind: revokeZone})
}

// RouteChanged withdraws cached interface verdicts as well as permissions.
func (b *Backend) RouteChanged(ctx context.Context, iface string, family int) error {
	return b.revoke(revokeRequest{ctx: ctx, kind: revokeRoute, iface: iface, family: family})
}

func (b *Backend) revoke(r revokeRequest) error {
	b.priorityMu.Lock()
	if !b.running {
		b.priorityMu.Unlock()
		return errBackendStopped
	}
	r.done = make(chan error, 1)
	b.pending = append(b.pending, r)
	if b.interrupt != nil {
		b.interrupt()
	}
	b.priorityMu.Unlock()
	select {
	case b.urgent <- struct{}{}:
	default:
	}
	select {
	case err := <-r.done:
		return err
	case <-r.ctx.Done():
		return r.ctx.Err()
	}
}

func (b *Backend) takeRevocations() []revokeRequest {
	b.priorityMu.Lock()
	defer b.priorityMu.Unlock()
	pending := b.pending
	b.pending = nil
	return pending
}

// Normal pf work can be interrupted by a revocation. Keep pf mutations in
// one goroutine so even a cancelled load cannot finish after a revoke.
func (b *Backend) ordinary(ctx context.Context) (context.Context, func()) {
	b.priorityMu.Lock()
	defer b.priorityMu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	if len(b.pending) != 0 {
		cancel()
	}
	b.interrupt = cancel
	return ctx, func() {
		cancel()
		b.priorityMu.Lock()
		b.interrupt = nil
		b.priorityMu.Unlock()
	}
}

// Run enforces the rules until ctx is cancelled, then removes everything it
// installed (anchor rules and tables, the pf enable reference).
func (b *Backend) Run(ctx context.Context) error {
	if b.eng == nil {
		return errors.New("pf: Options.Engine is nil")
	}
	if err := validAnchor(b.anchor); err != nil {
		return err
	}
	return b.runSession(ctx, b.run)
}

func (b *Backend) runSession(ctx context.Context, run func(context.Context) error) error {
	b.priorityMu.Lock()
	if b.running {
		b.priorityMu.Unlock()
		return errors.New("pf: backend is already running")
	}
	b.running = true
	b.priorityMu.Unlock()
	defer func() {
		b.priorityMu.Lock()
		defer b.priorityMu.Unlock()
		b.running = false
		for _, r := range b.pending {
			r.done <- errBackendStopped
		}
		b.pending = nil
	}()

	err := run(ctx)
	if err != nil {
		b.update(func(st *status) { st.setErr(err, time.Now()) })
	}
	return err
}

// status is what Status reports; it is written by the session.
type status struct {
	active      bool
	err         string // current problem; cleared by the next successful sync
	lastErr     string
	lastErrAt   time.Time
	lastSync    time.Time
	rules       []ruleStatus
	ifaces      []ifaceStatus
	skipped     []string
	appRedirect string   // "off", "addresses" or "all"
	appRules    []string // rules limited to apps enforced through the relay
	sniffing    []string
	pflog       string
	ruleset     string
}

func (st *status) setErr(err error, now time.Time) {
	st.err, st.lastErr, st.lastErrAt = err.Error(), err.Error(), now
}

type ruleStatus struct {
	Name      string   `json:"name"`
	Action    string   `json:"action"`
	Table     string   `json:"table"`
	Addresses int      `json:"addresses"`
	AllowedV4 []string `json:"allowed_v4,omitempty"` // interfaces IPv4 traffic may use
	AllowedV6 []string `json:"allowed_v6,omitempty"`
	Summary   string   `json:"summary"`
}

type ifaceStatus struct {
	Name     string `json:"name"`
	Family   int    `json:"family"`
	Country  string `json:"country,omitempty"`
	PublicIP string `json:"public_ip,omitempty"`
}

func (b *Backend) update(fn func(*status)) {
	b.mu.Lock()
	fn(&b.st)
	b.mu.Unlock()
}

func (b *Backend) Status() backend.Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.st
	d := map[string]any{
		"anchor":        b.anchor,
		"dry_run":       b.opts.DryRun,
		"rules":         slices.Clone(st.rules),
		"interfaces":    slices.Clone(st.ifaces),
		"skipped_rules": slices.Clone(st.skipped),
		"app_redirect":  st.appRedirect,
		"app_rules":     slices.Clone(st.appRules),
		"sniffing":      slices.Clone(st.sniffing),
		"pflog":         st.pflog,
		"ruleset":       st.ruleset,
	}
	if !st.lastSync.IsZero() {
		d["last_sync"] = st.lastSync
	}
	if st.lastErr != "" {
		d["last_error"], d["last_error_at"] = st.lastErr, st.lastErrAt
	}
	return backend.Status{Name: b.Name(), Active: st.active, Error: st.err, Detail: d}
}

// dnsUpdate is a domain with addresses the DNS map had not seen for it.
type dnsUpdate struct {
	domain string
	ips    []netip.Addr
}

// dnsSink passes DNS map updates for watched domains to the run loop without
// ever blocking the caller (sniffers, the proxy, resolvers).
type dnsSink struct {
	watched  atomic.Pointer[[]*rules.Matcher]
	ch       chan dnsUpdate
	overflow atomic.Bool // updates were dropped: the loop must rescan the DNS map
}

func newDNSSink() *dnsSink { return &dnsSink{ch: make(chan dnsUpdate, 4096)} }

func (k *dnsSink) setWatched(specs []ruleSpec) {
	ms := make([]*rules.Matcher, len(specs))
	for i := range specs {
		ms[i] = specs[i].rule.Matcher
	}
	k.watched.Store(&ms)
}

func (k *dnsSink) offer(domain string, ips []netip.Addr) {
	ms := k.watched.Load()
	if ms == nil || !slices.ContainsFunc(*ms, func(m *rules.Matcher) bool { return m.MatchHost(domain) }) {
		return
	}
	select {
	case k.ch <- dnsUpdate{domain: domain, ips: slices.Clone(ips)}:
	default:
		k.overflow.Store(true)
	}
}

// attach routes DNS map updates to k (nil detaches). The map has no
// unsubscribe, so the backend subscribes once and forwards to the current sink.
func (b *Backend) attach(k *dnsSink) {
	if k != nil {
		b.subscribe.Do(func() {
			b.eng.DNS().Subscribe(func(domain string, ips []netip.Addr) {
				if k := b.sink.Load(); k != nil {
					k.offer(domain, ips)
				}
			})
		})
	}
	b.sink.Store(k)
}
