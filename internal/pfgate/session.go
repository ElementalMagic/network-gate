package pfgate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netgate/internal/config"
	"netgate/internal/dnsmap"
	"netgate/internal/egress"
	"netgate/internal/policy"
)

const (
	watchInterval    = 2 * time.Second  // interface polling
	verdictInterval  = time.Minute      // periodic re-verification
	settleDelay      = 3 * time.Second  // after a network change, before re-probing
	wakeRetryWindow  = 20 * time.Second // maximum fast recovery after pf closes
	verdictTimeout   = time.Minute      // one round of interface verdicts
	lookupTimeout    = 10 * time.Second // one proactive DNS lookup
	resolveWorkers   = 8
	learnedRetention = time.Hour // keep addresses this long after DNS last named them
	mergeWindow      = 10 * time.Second
	cleanupTimeout   = 15 * time.Second
)

// pfControl changes pf. The real implementation runs pfctl; the dry-run one logs.
type pfControl interface {
	Enable(ctx context.Context) (token string, err error) // pfctl -E
	Release(ctx context.Context, token string) error      // pfctl -X
	LoadRules(ctx context.Context, ruleset string) error  // replace the anchor's rules
	ReplaceTable(ctx context.Context, table string, entries []string) error
	AddTable(ctx context.Context, table string, entries []string) error
	KillTable(ctx context.Context, table string) error
	Flush(ctx context.Context) error // remove the anchor's rules and tables
	// Verify reports what would silently stop enforcement: pf disabled
	// (errPFDisabled), or a main ruleset that no longer evaluates the anchor.
	Verify(ctx context.Context) error
}

var errPFDisabled = errors.New("pf is disabled")

// hooks are the session's dependencies on the operating system.
type hooks struct {
	pf         pfControl
	interfaces func() ([]netIface, error)
	resolver   policy.Resolver
	sniff      func(ctx context.Context) // DNS sniffing until ctx is done; nil = off
	pflog      func(ctx context.Context) // block logging until ctx is done; nil = off
	watch      time.Duration
	settle     time.Duration
}

type vkey struct {
	Rule  string // ruleSpec.id
	Iface ifaceKey
}

// verdict is whether a check rule's traffic may leave through an interface.
type verdict struct {
	Allow  bool
	Reason string
	Info   *egress.Info // visible egress of the interface, if probed
	Sig    string       // interface signature the verdict was computed for
}

type verdictResult struct {
	cgen    int
	key     vkey
	verdict verdict
	done    bool
}

// session is one Run of the backend. Fields below "owned by the run loop"
// are only touched by the goroutine executing run.
type session struct {
	b    *Backend
	eng  *policy.Engine
	log  *slog.Logger
	h    hooks
	base string // ruleset name pflog reports for the anchor

	sink *dnsSink
	view atomic.Pointer[view]
	wg   sync.WaitGroup

	// Owned by the run loop.
	cfg           *config.Config
	cgen          int
	specs         []ruleSpec
	apps          appPlan      // rules limited to apps, enforced through the relay
	self          []netip.Addr // this machine's addresses (never redirected)
	learned       map[string]map[netip.Addr]time.Time
	cands         map[ifaceKey]string
	verdicts      map[vkey]verdict
	ruleset       string
	gateReason    string
	loaded        bool
	tablesStale   bool
	rulesStale    bool                // the last ruleset load failed
	tables        map[string][]string // table contents as last applied
	counts        map[string]int
	created       map[string]bool // tables that may exist in pf
	touched       bool            // pf was changed: flush on exit
	tokens        []string        // pf enable references to release on exit
	verdictDone   chan verdictResult
	verdictCancel context.CancelFunc
	asleep        bool
	wakePending   bool
	retryUntil    time.Time
	verdictBusy   bool
	verdictAgain  bool
	resolveDone   chan struct{}
	resolveBusy   bool
	resolveAgain  bool
	resolveTick   *time.Ticker
	settleTimer   *time.Timer
}

func newSession(b *Backend, h hooks) *session {
	if h.watch <= 0 {
		h.watch = watchInterval
	}
	if h.settle <= 0 {
		h.settle = settleDelay
	}
	return &session{
		b: b, eng: b.eng, log: b.log, h: h, base: anchorBase(b.anchor), sink: newDNSSink(),
		learned: map[string]map[netip.Addr]time.Time{}, cands: map[ifaceKey]string{},
		verdicts: map[vkey]verdict{}, tables: map[string][]string{}, counts: map[string]int{},
		created: map[string]bool{}, verdictDone: make(chan verdictResult, 32), resolveDone: make(chan struct{}, 1),
	}
}

func (s *session) run(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer func() {
		cancel()
		s.wg.Wait()
		s.cleanup()
	}()
	s.b.update(func(st *status) { *st = status{} })
	s.b.attach(s.sink)

	// Start fail-closed: no interface is verified yet, so every check rule
	// blocks until the first verdicts arrive (within seconds).
	s.loadConfig()
	s.scanInterfaces()
	if _, err := s.applyRules(ctx, false); err != nil {
		return startErr(parent, err)
	}
	if err := s.syncTablesNow(ctx, true); err != nil {
		return startErr(parent, err)
	}
	token, err := s.h.pf.Enable(ctx)
	if err != nil {
		return startErr(parent, err)
	}
	s.tokens = append(s.tokens, token)
	s.b.update(func(st *status) { st.active = !s.b.opts.DryRun })
	s.log.Info("pf: enforcing", "anchor", s.b.anchor, "rules", len(s.specs), "dry_run", s.b.opts.DryRun)

	if s.h.sniff != nil {
		s.spawn(func() { s.h.sniff(ctx) })
	}
	if s.h.pflog != nil {
		s.spawn(func() { s.h.pflog(ctx) })
	}
	s.startVerdicts(ctx)
	s.startResolve(ctx)

	watch := time.NewTicker(s.h.watch)
	defer watch.Stop()
	reverify := time.NewTicker(verdictInterval)
	defer reverify.Stop()
	s.resolveTick = time.NewTicker(s.resolveInterval())
	defer s.resolveTick.Stop()
	s.settleTimer = time.NewTimer(time.Hour)
	s.settleTimer.Stop()
	defer s.settleTimer.Stop()

	for {
		for _, r := range s.b.takeRevocations() {
			r.done <- s.onRevocation(ctx, r)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-s.b.urgent:
		case <-s.b.zone:
			s.onZoneGate(ctx)
		case <-s.b.reload:
			s.onConfig(ctx)
		case <-watch.C:
			if s.eng.Config() != s.cfg {
				s.onConfig(ctx)
			}
			s.onWatch(ctx)
		case <-reverify.C:
			s.onReverify(ctx)
		case <-s.settleTimer.C:
			s.startVerdicts(ctx)
		case r := <-s.verdictDone:
			s.onVerdicts(ctx, r)
		case <-s.resolveTick.C:
			s.startResolve(ctx)
		case <-s.resolveDone:
			s.onResolved(ctx)
		case u := <-s.sink.ch:
			s.onDNS(ctx, u)
		}
	}
}

// startErr hides a startup failure caused by being stopped during startup.
func startErr(parent context.Context, err error) error {
	if parent.Err() != nil {
		return nil
	}
	return err
}

func (s *session) spawn(fn func()) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		fn()
	}()
}

// cleanup removes everything the session installed, even after a failed start.
func (s *session) cleanup() {
	s.b.attach(nil)
	if s.touched {
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		if err := s.h.pf.Flush(ctx); err != nil {
			s.log.Error("pf: could not remove netgate rules; run: sudo pfctl -a "+s.b.anchor+" -F all", "err", err)
		} else {
			s.log.Info("pf: removed netgate rules and tables", "anchor", s.b.anchor)
		}
		cancel()
	}
	for _, token := range s.tokens {
		ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
		if err := s.h.pf.Release(ctx, token); err != nil {
			s.log.Warn("pf: could not release the pf enable reference", "token", token, "err", err)
		}
		cancel()
	}
	s.b.update(func(st *status) { st.active, st.sniffing, st.pflog = false, nil, "" })
}

func (s *session) resolveInterval() time.Duration {
	if d := time.Duration(s.cfg.Firewall.ResolveInterval); d > 0 {
		return d
	}
	return 5 * time.Minute
}

// loadConfig picks up the engine's current configuration.
func (s *session) loadConfig() {
	cfg := s.eng.Config()
	s.cfg = cfg
	if !cfg.Timezone.GateEnabled() {
		s.asleep, s.wakePending, s.retryUntil = false, false, time.Time{}
	}
	s.cancelVerdicts()
	specs, skipped := selectRules(cfg)
	s.specs = specs
	s.apps = appPlan{}
	if s.b.opts.Redirect.Port != 0 && !cfg.Firewall.DisableAppRedirect && len(skipped) > 0 {
		s.apps, skipped = selectAppRules(cfg), nil
		mode := "addresses of the rules"
		if s.apps.all {
			mode = "all destinations (a rule has programs but no addresses)"
		}
		s.log.Info("pf: rules limited to apps: user TCP is sent through netgate's relay, which checks the program",
			"rules", s.apps.names, "redirected", mode)
	}
	if len(skipped) > 0 {
		s.log.Warn("pf: rules limited to apps cannot be enforced by pf (it does not know which program sent a packet); they apply to proxied and jailed traffic only",
			"rules", skipped)
	}
	if cfg.DefaultAction != config.ActionAllow {
		s.log.Warn("pf: default_action is not enforced by pf: blocking every unlisted destination would also cut the VPN client's own connection; only listed destinations are filtered",
			"default_action", cfg.DefaultAction)
	}
	s.sink.setWatched(s.watchedSpecs())
	s.refreshLearned(time.Now())
	appMode, appRules := "off", s.apps.names
	switch {
	case s.apps.all:
		appMode = "all"
	case s.apps.active():
		appMode = "addresses"
	}
	s.b.update(func(st *status) { st.skipped, st.appRedirect, st.appRules = skipped, appMode, appRules })
}

// watchedSpecs are the rules whose domains are learned from DNS: the
// address rules and the rules limited to apps.
func (s *session) watchedSpecs() []ruleSpec {
	return append(slices.Clone(s.specs), s.apps.specs...)
}

func (s *session) watches(domain string) bool {
	return ruleForDomain(s.specs, domain) >= 0 || ruleForDomain(s.apps.specs, domain) >= 0
}

// redirectRules is what the ruleset needs for rules limited to apps, or nil.
func (s *session) redirectRules() *redirectRules {
	if !s.apps.active() {
		return nil
	}
	return &redirectRules{Redirect: s.b.opts.Redirect, All: s.apps.all, Self: s.self}
}

func (s *session) onConfig(ctx context.Context) {
	s.log.Info("pf: configuration changed, resyncing")
	s.loadConfig()
	s.pruneVerdicts()
	s.logErr(s.apply(ctx, true))
	s.resolveTick.Reset(s.resolveInterval())
	s.startVerdicts(ctx)
	s.startResolve(ctx)
}

func (s *session) scanInterfaces() bool {
	ifs, err := s.h.interfaces()
	if err != nil {
		s.log.Warn("pf: cannot list interfaces", "err", err)
		return false
	}
	var self []netip.Addr
	for _, ifi := range ifs {
		self = append(self, ifi.Addrs...)
	}
	slices.SortFunc(self, netip.Addr.Compare)
	s.self = slices.Compact(self)
	cands := candidates(ifs)
	if maps.Equal(cands, s.cands) {
		return false
	}
	s.cands = cands
	return true
}

// onWatch reacts to interface changes. Interfaces that changed or vanished
// lose their verdicts at once (fail closed); everything is re-probed once
// the network has settled and the egress cache has noticed the change.
func (s *session) onWatch(ctx context.Context) {
	if s.wakePending {
		ioCtx, finish := s.b.ordinary(ctx)
		_, err := s.applyRules(ioCtx, true)
		finish()
		if err != nil {
			s.logErr(err)
			return
		}
		s.resume(ctx)
	}
	if s.rulesStale || s.eng.TimezoneGateReason(s.cfg.Timezone) != s.gateReason {
		s.logErr(s.apply(ctx, false))
	}
	if s.tablesStale || s.sink.overflow.Swap(false) {
		s.refreshLearned(time.Now())
		s.logErr(s.syncTables(ctx, false))
	}
	if !s.scanInterfaces() {
		return
	}
	s.cancelVerdicts()
	n := len(s.verdicts)
	s.pruneVerdicts()
	s.log.Info("pf: network change detected, re-verifying interfaces", "interfaces", s.candNames())
	if len(s.verdicts) != n {
		s.logErr(s.apply(ctx, false))
	} else {
		s.updateStatus()
	}
	s.settleTimer.Reset(s.h.settle)
}

// onReverify runs every minute: it checks that pf still enforces, catches
// DNS answers the map did not report (it only reports never-seen pairs, so
// an address dropped after its retention can come back silently), and
// re-verifies every interface.
func (s *session) onReverify(ctx context.Context) {
	s.checkPF(ctx)
	s.refreshLearned(time.Now())
	s.logErr(s.syncTables(ctx, false))
	s.startVerdicts(ctx)
}

// checkPF re-enables pf if someone disabled it and reports a main ruleset
// that no longer reaches the anchor; both silently stop enforcement.
func (s *session) checkPF(ctx context.Context) {
	ctx, finish := s.b.ordinary(ctx)
	defer finish()
	err := s.h.pf.Verify(ctx)
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, errPFDisabled) {
		s.log.Warn("pf: pf was disabled by another program; enabling it again")
		token, eerr := s.h.pf.Enable(ctx)
		if eerr == nil {
			s.tokens = append(s.tokens, token)
			err = nil
		} else {
			err = fmt.Errorf("%w and enabling it failed: %v", err, eerr)
		}
	}
	if err != nil {
		s.logErr(fmt.Errorf("pf rules are not in effect: %w", err))
	}
	active := err == nil && !s.b.opts.DryRun
	s.b.update(func(st *status) { st.active = active })
}

func (s *session) candNames() []string {
	var out []string
	for k := range s.cands {
		out = append(out, fmt.Sprintf("%s/v%d", k.Name, k.Family))
	}
	slices.Sort(out)
	return out
}

func (s *session) cancelVerdicts() {
	s.cgen++
	if s.verdictCancel != nil {
		s.verdictCancel()
	}
	s.verdictBusy, s.verdictAgain, s.verdictCancel = false, false, nil
}

func (s *session) onRevocation(ctx context.Context, r revokeRequest) error {
	if ctx.Err() != nil {
		return errBackendStopped
	}
	if !s.cfg.Timezone.GateEnabled() || !s.eng.Config().Timezone.GateEnabled() {
		return nil
	}
	deadline, cancel := context.WithCancel(r.ctx)
	stop := context.AfterFunc(ctx, cancel)
	defer func() {
		stop()
		cancel()
	}()
	switch {
	case r.kind == revokePower:
		return s.onPower(ctx, deadline, r.asleep)
	case r.kind == revokeRoute && !s.asleep:
		if r.iface == "" && r.family == 0 {
			return s.onPower(ctx, deadline, false)
		}
		return s.onRoute(ctx, deadline, r.iface, r.family)
	default:
		return s.revokeRules(deadline, true)
	}
}

func (s *session) onPower(ctx, deadline context.Context, asleep bool) error {
	s.asleep, s.wakePending = true, !asleep
	s.retryUntil = time.Time{}
	s.cancelVerdicts()
	clear(s.verdicts)
	s.settleTimer.Stop()
	err := s.revokeRules(deadline, true)
	if err == nil && !asleep {
		s.resume(ctx)
	}
	return err
}

func (s *session) onRoute(ctx, deadline context.Context, iface string, family int) error {
	s.cancelVerdicts()
	s.settleTimer.Stop()
	s.scanInterfaces()
	s.pruneVerdicts()
	maps.DeleteFunc(s.verdicts, func(k vkey, _ verdict) bool {
		return (iface == "" || k.Iface.Name == iface) && (family == 0 || k.Iface.Family == family)
	})
	if err := s.revokeRules(deadline, false); err != nil {
		// Let onWatch finish the close before accepting new verdicts.
		s.asleep, s.wakePending = true, true
		clear(s.verdicts)
		return err
	}
	s.retryUntil = time.Now().Add(wakeRetryWindow)
	s.startVerdicts(ctx)
	return nil
}

func (s *session) revokeRules(ctx context.Context, all bool) error {
	var lastErr error
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 600*time.Millisecond)
		_, err := s.applyRules(attempt, all)
		cancel()
		if err == nil {
			if lastErr != nil {
				s.log.Info("pf: revocation succeeded after retry")
			}
			return nil
		}
		if lastErr == nil {
			s.log.Warn("pf: revocation failed, retrying", "err", err)
		}
		lastErr = err
		select {
		case <-ctx.Done():
		case <-time.After(40 * time.Millisecond):
		}
	}
	err := errors.Join(lastErr, ctx.Err())
	if lastErr != nil {
		s.logErr(fmt.Errorf("revocation failed: %w", err))
	}
	return err
}

func (s *session) resume(ctx context.Context) {
	s.wakePending, s.asleep = false, false
	if s.cfg.Timezone.GateEnabled() {
		s.retryUntil = time.Now().Add(wakeRetryWindow)
	}
	s.scanInterfaces()
	s.startVerdicts(ctx)
}

func (s *session) startVerdicts(ctx context.Context) {
	if s.asleep {
		return
	}
	if s.verdictBusy {
		s.verdictAgain = true
		return
	}
	var checks []ruleSpec
	for _, sp := range s.specs {
		if sp.Action == config.ActionCheck {
			checks = append(checks, sp)
		}
	}
	if len(checks) == 0 {
		return
	}
	if len(s.cands) == 0 {
		return
	}
	s.verdictBusy = true
	cgen, cands, eng := s.cgen, maps.Clone(s.cands), s.eng
	var retryUntil time.Time
	if s.cfg.Timezone.GateEnabled() && time.Now().Before(s.retryUntil) {
		retryUntil = s.retryUntil
	}
	probeCtx, cancel := context.WithCancel(ctx)
	s.verdictCancel = cancel
	s.spawn(func() {
		defer cancel()
		send := func(r verdictResult) {
			r.cgen = cgen
			select {
			case s.verdictDone <- r:
			case <-probeCtx.Done():
			}
		}
		computeVerdicts(probeCtx, eng, checks, cands, retryUntil, send)
		send(verdictResult{done: true})
	})
}

// Each rule/interface/family publishes its verdict as soon as its probes
// complete. Other paths may finish much later.
func computeVerdicts(ctx context.Context, eng *policy.Engine, specs []ruleSpec, cands map[ifaceKey]string, retryUntil time.Time, send func(verdictResult)) {
	deadline := time.Now().Add(verdictTimeout)
	if !retryUntil.IsZero() {
		deadline = retryUntil
		ctx = egress.WithFreshProbes(ctx)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var wg sync.WaitGroup
	for _, sp := range specs {
		for k, sig := range cands {
			wg.Go(func() {
				delay := 500 * time.Millisecond
				for ctx.Err() == nil {
					allow, reason, info, probed := eng.InterfaceVerdict(ctx, sp.rule, k.Name, k.Family)
					send(verdictResult{key: vkey{sp.id, k}, verdict: verdict{Allow: allow, Reason: reason, Info: info, Sig: sig}})
					if probed || retryUntil.IsZero() {
						return
					}
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
					delay = min(3*time.Second, 2*delay)
				}
			})
		}
	}
	wg.Wait()
}

// onZoneGate rewrites rules for the new gate state. When the gate opens
// because the daemon just reached the VPN exit, paths whose own probes failed
// earlier (e.g. the tunnel came back after the wake retry window) are probed
// again at once instead of waiting for the next periodic re-verification.
func (s *session) onZoneGate(ctx context.Context) {
	s.logErr(s.apply(ctx, false))
	if !s.cfg.Timezone.GateEnabled() || s.asleep || s.gateReason != "" || !s.unprobedCheckPaths() {
		return
	}
	s.cancelVerdicts()
	s.verdictBusy = false
	s.retryUntil = time.Now().Add(wakeRetryWindow)
	s.startVerdicts(ctx)
}

// unprobedCheckPaths reports whether some check rule lacks a probed verdict
// for a current interface path.
func (s *session) unprobedCheckPaths() bool {
	for _, sp := range s.specs {
		if sp.Action != config.ActionCheck {
			continue
		}
		for k := range s.cands {
			if v, ok := s.verdicts[vkey{sp.id, k}]; !ok || !v.Allow && v.Info == nil {
				return true
			}
		}
	}
	return false
}

func (s *session) onVerdicts(ctx context.Context, r verdictResult) {
	if r.cgen != s.cgen {
		return
	}
	if !r.done {
		if s.cands[r.key.Iface] == r.verdict.Sig {
			s.verdicts[r.key] = r.verdict
			s.logErr(s.apply(ctx, false))
		}
		return
	}
	s.verdictBusy, s.verdictCancel = false, nil
	s.retryUntil = time.Time{}
	if s.verdictAgain {
		s.verdictAgain = false
		s.startVerdicts(ctx)
	}
}

// pruneVerdicts drops verdicts of rules that changed and of interfaces that
// vanished or changed.
func (s *session) pruneVerdicts() {
	ids := map[string]bool{}
	for _, sp := range s.specs {
		if sp.Action == config.ActionCheck {
			ids[sp.id] = true
		}
	}
	for k, v := range s.verdicts {
		if !ids[k.Rule] || s.cands[k.Iface] != v.Sig {
			delete(s.verdicts, k)
		}
	}
}

// allowed lists, per spec, the interfaces its traffic may use for IPv4 and IPv6.
func (s *session) allowed(gateReason string) [][2][]string {
	out := make([][2][]string, len(s.specs))
	if gateReason != "" {
		return out
	}
	idx := map[string]int{}
	for i, sp := range s.specs {
		idx[sp.id] = i
	}
	for k, v := range s.verdicts {
		i, ok := idx[k.Rule]
		if !ok || !v.Allow || s.specs[i].Action != config.ActionCheck {
			continue
		}
		if s.eng.TimezoneExitReason(s.cfg.Timezone, v.Info, k.Iface.Family) != "" {
			continue
		}
		f := 0
		if k.Iface.Family == 6 {
			f = 1
		}
		out[i][f] = append(out[i][f], k.Iface.Name)
	}
	for i := range out {
		slices.Sort(out[i][0])
		slices.Sort(out[i][1])
	}
	return out
}

func (s *session) infos() map[ifaceKey]*egress.Info {
	out := map[ifaceKey]*egress.Info{}
	for k, v := range s.verdicts {
		if v.Info != nil && out[k.Iface] == nil {
			out[k.Iface] = v.Info
		}
	}
	return out
}

// apply loads the anchor ruleset if it changed and publishes the view used
// to explain pflog records. Verdict changes keep the existing persist tables.
// Configuration changes also replace their contents.
func (s *session) apply(ctx context.Context, forceTables bool) error {
	ioCtx, finish := s.b.ordinary(ctx)
	_, err := s.applyRules(ioCtx, false)
	finish()
	if err != nil {
		s.tablesStale = s.tablesStale || forceTables
		return err
	}
	if forceTables {
		return s.syncTables(ctx, true)
	}
	return nil
}

func (s *session) applyRules(ctx context.Context, revoke bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.gateReason = s.eng.TimezoneGateReason(s.cfg.Timezone)
	if revoke || s.asleep {
		if s.gateReason == "" {
			s.gateReason = "rechecking traffic paths"
		}
	}
	allowed := s.allowed(s.gateReason)
	text, refs := renderRuleset(s.specs, allowed, s.redirectRules())
	if s.eng.PauseState().Paused {
		text = "# netgate: protection paused, nothing is filtered\n"
	}
	changed := text != s.ruleset || !s.loaded || s.rulesStale
	if changed {
		s.touched = true
		if err := s.h.pf.LoadRules(ctx, text); err != nil {
			s.rulesStale = true
			s.updateStatus()
			return false, fmt.Errorf("load pf ruleset: %w", err)
		}
		s.ruleset, s.loaded, s.rulesStale = text, true, false
	}
	reportedVerdicts := maps.Clone(s.verdicts)
	for k, v := range reportedVerdicts {
		reason := s.gateReason
		if reason == "" && v.Allow {
			reason = s.eng.TimezoneExitReason(s.cfg.Timezone, v.Info, k.Iface.Family)
		}
		if reason != "" {
			v.Allow, v.Reason = false, reason
			reportedVerdicts[k] = v
		}
	}
	s.view.Store(&view{specs: s.specs, refs: refs, verdicts: reportedVerdicts, infos: s.infos(), gateReason: s.gateReason})
	s.updateStatus()
	if changed {
		s.logEnforcement(allowed)
	}
	return changed, nil
}

func (s *session) logEnforcement(allowed [][2][]string) {
	infos := s.infos()
	for i, sp := range s.specs {
		s.log.Info("pf: " + sp.summary(allowed[i], infos, s.counts[sp.table]))
	}
	s.log.Debug("pf: anchor ruleset", "anchor", s.b.anchor, "ruleset", "\n"+s.ruleset)
}

// syncTables brings every table to its desired content: -T replace when
// forced, new, or when entries must go; -T add when entries only grow.
func (s *session) syncTables(ctx context.Context, force bool) error {
	ctx, finish := s.b.ordinary(ctx)
	defer finish()
	err := s.syncTablesNow(ctx, force || s.tablesStale)
	s.tablesStale = err != nil
	return err
}

func (s *session) syncTablesNow(ctx context.Context, force bool) error {
	static := make([][]netip.Prefix, len(s.specs))
	for i, sp := range s.specs {
		static[i] = sp.prefixes
	}
	built := buildTables(static, assignLearned(s.specs, s.learned))
	type wantTable struct {
		name, rule string
		tc         tableContent
	}
	want := make([]wantTable, 0, len(s.specs)+1)
	for i, sp := range s.specs {
		want = append(want, wantTable{sp.table, sp.Name, built[i]})
	}
	if s.apps.active() && !s.apps.all {
		e := appEntries(s.apps.specs, s.learned)
		want = append(want, wantTable{"ng_apps", strings.Join(s.apps.names, ","), tableContent{Entries: e, Count: len(e)}})
	}
	var errs []error
	names := map[string]bool{}
	for _, w := range want {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name, tc := w.name, w.tc
		names[name] = true
		cur, ok := s.tables[name]
		var err error
		switch add, removed := diffEntries(cur, tc.Entries); {
		case force || !ok || removed:
			err = s.h.pf.ReplaceTable(ctx, name, tc.Entries)
		case len(add) > 0:
			err = s.h.pf.AddTable(ctx, name, add)
			if err == nil {
				s.log.Debug("pf: table extended", "table", name, "rule", w.rule, "added", add)
			}
		default:
			continue
		}
		s.touched, s.created[name] = true, true
		if err != nil {
			errs = append(errs, fmt.Errorf("table %s: %w", name, err))
			delete(s.tables, name) // unknown content: replace next time
			continue
		}
		s.tables[name], s.counts[name] = tc.Entries, tc.Count
	}
	for name := range s.created {
		if names[name] {
			continue
		}
		if err := s.h.pf.KillTable(ctx, name); err != nil {
			errs = append(errs, fmt.Errorf("table %s: %w", name, err))
			continue
		}
		delete(s.created, name)
		delete(s.tables, name)
		delete(s.counts, name)
	}
	err := errors.Join(errs...)
	if err == nil {
		stale := s.rulesStale
		s.b.update(func(st *status) {
			st.lastSync = time.Now()
			if !stale {
				st.err = ""
			}
		})
	}
	s.updateStatus()
	return err
}

// diffEntries returns the entries of want missing from cur, and whether cur
// has entries want does not.
func diffEntries(cur, want []string) (add []string, removed bool) {
	have := make(map[string]bool, len(cur))
	for _, e := range cur {
		have[e] = true
	}
	for _, e := range want {
		if have[e] {
			delete(have, e)
		} else {
			add = append(add, e)
		}
	}
	return add, len(have) > 0
}

// onDNS adds newly learned addresses of watched domains to their tables.
func (s *session) onDNS(ctx context.Context, u dnsUpdate) {
	now := time.Now()
	s.learn(u, now)
drain:
	for range cap(s.sink.ch) {
		select {
		case u := <-s.sink.ch:
			s.learn(u, now)
		default:
			break drain
		}
	}
	s.logErr(s.syncTables(ctx, false))
}

func (s *session) learn(u dnsUpdate, now time.Time) {
	if !s.watches(u.domain) {
		return
	}
	m := s.learned[u.domain]
	if m == nil {
		m = map[netip.Addr]time.Time{}
		s.learned[u.domain] = m
	}
	for _, ip := range u.ips {
		if ip = ip.Unmap().WithZone(""); learnable(ip) {
			m[ip] = now
		}
	}
	if len(m) == 0 {
		delete(s.learned, u.domain)
	}
}

// refreshLearned merges the DNS map's unexpired answers for watched domains
// and forgets addresses no answer named for a while. Addresses outlive
// their DNS TTL so long-lived connections stay covered after a CDN rotates
// its addresses.
func (s *session) refreshLearned(now time.Time) {
	keep := max(learnedRetention, 2*s.resolveInterval())
	for d, ips := range s.eng.DNS().Domains() {
		if s.watches(d) {
			s.learn(dnsUpdate{domain: d, ips: ips}, now)
		}
	}
	for d, m := range s.learned {
		if !s.watches(d) {
			delete(s.learned, d)
			continue
		}
		maps.DeleteFunc(m, func(_ netip.Addr, seen time.Time) bool { return now.Sub(seen) > keep })
		if len(m) == 0 {
			delete(s.learned, d)
		}
	}
}

func (s *session) startResolve(ctx context.Context) {
	if s.resolveBusy {
		s.resolveAgain = true
		return
	}
	s.resolveBusy = true
	domains, ttl, dns, r, log := resolvable(s.watchedSpecs()), 2*s.resolveInterval(), s.eng.DNS(), s.h.resolver, s.log
	s.spawn(func() {
		ok := resolveDomains(ctx, r, dns, domains, ttl)
		log.Debug("pf: resolved watched domains", "domains", len(domains), "resolved", ok)
		select {
		case s.resolveDone <- struct{}{}:
		case <-ctx.Done():
		}
	})
}

// onResolved rebuilds every table from scratch after a resolve round.
func (s *session) onResolved(ctx context.Context) {
	s.resolveBusy = false
	s.refreshLearned(time.Now())
	s.logErr(s.syncTables(ctx, true))
	if s.resolveAgain {
		s.resolveAgain = false
		s.startResolve(ctx)
	}
}

// resolveDomains looks domains up so their addresses are in the DNS map
// (and thus in the tables) before any program connects to them.
func resolveDomains(ctx context.Context, r policy.Resolver, dns *dnsmap.Map, domains []string, ttl time.Duration) int {
	if r == nil || len(domains) == 0 {
		return 0
	}
	work := make(chan string)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for range min(resolveWorkers, len(domains)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range work {
				lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
				ips, err := r.LookupNetIP(lctx, "ip", d)
				cancel()
				if err == nil && len(ips) > 0 {
					dns.Add(d, ips, ttl)
					ok.Add(1)
				}
			}
		}()
	}
feed:
	for _, d := range domains {
		select {
		case work <- d:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	return int(ok.Load())
}

func (s *session) logErr(err error) {
	if err == nil {
		return
	}
	s.log.Error("pf: sync failed", "err", err)
	s.b.update(func(st *status) { st.setErr(err, time.Now()) })
}

func (s *session) updateStatus() {
	allowed := s.allowed(s.gateReason)
	infos := s.infos()
	rules := make([]ruleStatus, len(s.specs))
	for i, sp := range s.specs {
		n := s.counts[sp.table]
		rules[i] = ruleStatus{
			Name: sp.Name, Action: sp.Action, Table: sp.table, Addresses: n,
			AllowedV4: allowed[i][0], AllowedV6: allowed[i][1], Summary: sp.summary(allowed[i], infos, n),
		}
	}
	ifaces := make([]ifaceStatus, 0, len(s.cands))
	for k := range s.cands {
		is := ifaceStatus{Name: k.Name, Family: k.Family}
		if info := infos[k]; info != nil {
			is.Country = info.Country
			if info.PublicIP.IsValid() {
				is.PublicIP = info.PublicIP.String()
			}
		}
		ifaces = append(ifaces, is)
	}
	slices.SortFunc(ifaces, func(a, b ifaceStatus) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Family, b.Family))
	})
	ruleset := s.ruleset
	s.b.update(func(st *status) { st.rules, st.ifaces, st.ruleset = rules, ifaces, ruleset })
}

func (b *Backend) setSniffing(ifaces []string) {
	b.update(func(st *status) { st.sniffing = ifaces })
}

func (b *Backend) setPflog(state string) {
	b.update(func(st *status) { st.pflog = state })
}
