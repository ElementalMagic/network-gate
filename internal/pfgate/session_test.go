package pfgate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/policy"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeProber reports a fixed country per interface.
type fakeProber struct {
	mu        sync.Mutex
	countries map[string]string
}

func (p *fakeProber) set(iface, country string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.countries == nil {
		p.countries = map[string]string{}
	}
	p.countries[iface] = country
}

func (p *fakeProber) Interface(_ context.Context, iface string, family int) (egress.Info, error) {
	p.mu.Lock()
	c := p.countries[iface]
	p.mu.Unlock()
	if c == "" {
		return egress.Info{}, fmt.Errorf("probe via %s failed", iface)
	}
	return egress.Info{Interface: iface, Family: family, Country: c, PublicIP: netip.MustParseAddr("192.0.2.200")}, nil
}

func (p *fakeProber) Visible(context.Context, netip.Addr) (egress.Info, error) {
	return egress.Info{}, errors.New("unused")
}
func (p *fakeProber) Source(context.Context) (egress.Info, error) {
	return egress.Info{}, errors.New("unused")
}
func (p *fakeProber) SourceCached() (egress.Info, bool) { return egress.Info{}, false }
func (p *fakeProber) Proxy(context.Context, string) (egress.Info, error) {
	return egress.Info{}, errors.New("no proxy")
}

// fakePF records what the session asks pf to do.
type fakePF struct {
	mu       sync.Mutex
	ruleset  string
	loads    int
	tables   map[string][]string
	adds     []string
	enabled  int
	released []string
	flushed  bool
	verify   []error // returned by successive Verify calls
}

func (f *fakePF) do(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakePF) Enable(context.Context) (token string, err error) {
	f.do(func() {
		f.enabled++
		token = fmt.Sprint(1233 + f.enabled)
	})
	return token, nil
}
func (f *fakePF) Release(_ context.Context, token string) error {
	f.do(func() { f.released = append(f.released, token) })
	return nil
}
func (f *fakePF) Verify(context.Context) (err error) {
	f.do(func() {
		if len(f.verify) > 0 {
			err, f.verify = f.verify[0], f.verify[1:]
		}
	})
	return err
}
func (f *fakePF) LoadRules(_ context.Context, rs string) error {
	f.do(func() { f.ruleset, f.loads = rs, f.loads+1 })
	return nil
}
func (f *fakePF) ReplaceTable(_ context.Context, t string, e []string) error {
	f.do(func() { f.tables[t] = slices.Clone(e) })
	return nil
}
func (f *fakePF) AddTable(_ context.Context, t string, e []string) error {
	f.do(func() {
		f.tables[t] = append(f.tables[t], e...)
		f.adds = append(f.adds, t+":"+strings.Join(e, ","))
	})
	return nil
}
func (f *fakePF) KillTable(_ context.Context, t string) error {
	f.do(func() { delete(f.tables, t) })
	return nil
}
func (f *fakePF) Flush(context.Context) error {
	f.do(func() { f.flushed, f.ruleset, f.tables = true, "", map[string][]string{} })
	return nil
}

func (f *fakePF) has(table, entry string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.tables[table], entry)
}

func (f *fakePF) rules() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ruleset
}

type fakeNet struct {
	mu  sync.Mutex
	ifs []netIface
}

func (n *fakeNet) list() ([]netIface, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.ifs), nil
}

func (n *fakeNet) set(ifs ...netIface) {
	n.mu.Lock()
	n.ifs = ifs
	n.mu.Unlock()
}

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips, ok := r[host]; ok {
		return ips, nil
	}
	return nil, errors.New("no such host")
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSessionLifecycle(t *testing.T) {
	ip := netip.MustParseAddr
	cfg := testConfig(t)
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	prober.set("en0", "RU")
	eng := policy.New(cfg, prober, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard})

	en0 := netIface{Name: "en0", Index: 4, Flags: net.FlagUp, Addrs: []netip.Addr{ip("192.168.1.10"), ip("2001:db8::10")}}
	utun := netIface{Name: "utun16", Index: 33, Flags: net.FlagUp | net.FlagPointToPoint, Addrs: []netip.Addr{ip("10.8.0.2")}}
	lo := netIface{Name: "lo0", Index: 1, Flags: net.FlagUp | net.FlagLoopback, Addrs: []netip.Addr{ip("127.0.0.1")}}
	nw := &fakeNet{}
	nw.set(lo, en0, utun)
	pf := &fakePF{tables: map[string][]string{}}
	s := newSession(b, hooks{
		pf: pf, interfaces: nw.list, watch: 10 * time.Millisecond, settle: 10 * time.Millisecond,
		resolver: fakeResolver{"chatgpt.com": {ip("104.18.32.47"), ip("2606:4700::6812:202f")}, "ads.example": {ip("192.0.2.66")}},
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()

	// Verified: IPv4 may use the DE tunnel; en0 (RU) and IPv6 are blocked.
	waitFor(t, "IPv4 allowed via utun16", func() bool {
		return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0> tag NG_OK_0 no state\n"+
			"block drop out log quick inet to <ng_r0> ! tagged NG_OK_0\n"+
			"block drop out log quick inet6 to <ng_r0>\n")
	})
	if strings.Contains(pf.rules(), "pass out on en0") {
		t.Errorf("en0 (RU) allowed:\n%s", pf.rules())
	}
	waitFor(t, "resolved and static addresses in the tables", func() bool {
		return pf.has("ng_r0", "104.18.32.47") && pf.has("ng_r0", "2606:4700::6812:202f") &&
			pf.has("ng_r0", "203.0.113.0/24") && pf.has("ng_r2", "192.0.2.66") && pf.has("ng_r2", "198.51.100.66")
	})
	st := b.Status()
	rules := st.Detail["rules"].([]ruleStatus)
	if !st.Active || st.Name != "pf" || len(rules) != 3 ||
		!strings.HasPrefix(rules[0].Summary, "rule ai: allowed IPv4 via utun16 (DE), IPv6 via nothing; blocked elsewhere;") {
		t.Errorf("status = %+v", st)
	}
	if sk := st.Detail["skipped_rules"].([]string); !slices.Equal(sk, []string{"terminal"}) {
		t.Errorf("skipped = %v", sk)
	}

	// A sniffed answer for a watched subdomain is added at once; sinkhole
	// and private answers are not.
	eng.DNS().Add("sinkhole.chatgpt.com", []netip.Addr{ip("0.0.0.0"), ip("127.0.0.1"), ip("192.168.1.1"), ip("fe80::1")}, time.Minute)
	eng.DNS().Add("api.chatgpt.com", []netip.Addr{ip("192.0.2.99")}, time.Minute)
	eng.DNS().Add("unrelated.example", []netip.Addr{ip("192.0.2.98")}, time.Minute)
	waitFor(t, "learned address added", func() bool { return pf.has("ng_r0", "192.0.2.99") })
	pf.mu.Lock()
	if !slices.Contains(pf.adds, "ng_r0:192.0.2.99") {
		t.Errorf("not added incrementally: %v", pf.adds)
	}
	pf.mu.Unlock()
	for _, bad := range []string{"0.0.0.0", "127.0.0.1", "192.168.1.1", "fe80::1"} {
		if pf.has("ng_r0", bad) {
			t.Errorf("sinkhole/private answer %s entered the table", bad)
		}
	}

	// The VPN drops: utun16 is gone, so nothing may pass any more.
	nw.set(lo, en0)
	waitFor(t, "fail closed after the tunnel vanished", func() bool {
		return strings.Contains(pf.rules(), "block drop out log quick inet to <ng_r0>\n")
	})

	// It reconnects as utun17 in NL, which is not allowed either; then the
	// config changes to allow NL.
	prober.set("utun17", "NL")
	nw.set(lo, en0, netIface{Name: "utun17", Index: 34, Flags: net.FlagUp, Addrs: []netip.Addr{ip("10.9.0.2")}})
	cfg2 := testConfig(t)
	cfg2.Rules[0].Countries = []string{"DE", "NL"}
	if err := cfg2.Finalize(cfg.Path); err != nil {
		t.Fatal(err)
	}
	eng.Update(cfg2)
	b.Reload()
	waitFor(t, "NL tunnel allowed after reload", func() bool {
		return strings.Contains(pf.rules(), "pass out on utun17 inet to <ng_r0> tag NG_OK_0 no state\n")
	})
	if !pf.has("ng_r0", "192.0.2.99") {
		t.Error("learned address lost on reload")
	}

	// Without the block rule, "bank" moves to index 2: ng_r2 becomes its
	// table and the now unused ng_r3 is removed.
	cfg3 := testConfig(t)
	cfg3.Rules = slices.Delete(cfg3.Rules, 2, 3)
	if err := cfg3.Finalize(cfg.Path); err != nil {
		t.Fatal(err)
	}
	eng.Update(cfg3) // picked up by polling, without Reload
	waitFor(t, "tables follow the rule order", func() bool {
		pf.mu.Lock()
		defer pf.mu.Unlock()
		_, r3 := pf.tables["ng_r3"]
		return !r3 && !slices.Contains(pf.tables["ng_r2"], "198.51.100.66") &&
			!strings.Contains(pf.ruleset, "block drop out log quick to <ng_r2>")
	})

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run = %v", err)
	}
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.enabled != 1 || !pf.flushed || !slices.Equal(pf.released, []string{"1234"}) {
		t.Errorf("cleanup: enabled=%v flushed=%v released=%q", pf.enabled, pf.flushed, pf.released)
	}
	if st := b.Status(); st.Active {
		t.Error("still active after Run returned")
	}
}

// failingPF fails to load the ruleset.
type failingPF struct{ fakePF }

func (f *failingPF) LoadRules(context.Context, string) error { return errors.New("syntax error") }

func TestSessionStartFailureCleansUp(t *testing.T) {
	eng := policy.New(testConfig(t), &fakeProber{}, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard})
	pf := &failingPF{fakePF{tables: map[string][]string{}}}
	s := newSession(b, hooks{pf: pf, interfaces: (&fakeNet{}).list})
	err := s.run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("run = %v", err)
	}
	if !pf.flushed || pf.enabled != 0 || len(pf.released) != 0 {
		t.Errorf("flushed=%v enabled=%v released=%v", pf.flushed, pf.enabled, pf.released)
	}
}

func TestRunValidates(t *testing.T) {
	if err := New(Options{}).Run(context.Background()); err == nil {
		t.Error("Run without an engine succeeded")
	}
	eng := policy.New(testConfig(t), &fakeProber{}, nil, nil, discard)
	if err := New(Options{Engine: eng, Anchor: "bad anchor"}).Run(context.Background()); err == nil {
		t.Error("Run with a bad anchor succeeded")
	}
	b := New(Options{Engine: eng})
	if b.Name() != "pf" || b.anchor != defaultAnchor {
		t.Errorf("defaults: %q %q", b.Name(), b.anchor)
	}
	b.Reload()
	b.Reload() // never blocks
}

func TestCheckPF(t *testing.T) {
	eng := policy.New(testConfig(t), &fakeProber{}, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard})
	pf := &fakePF{tables: map[string][]string{}, verify: []error{errPFDisabled, errors.New("main ruleset replaced"), nil}}
	s := newSession(b, hooks{pf: pf})
	s.tokens = []string{"1"}

	s.checkPF(context.Background()) // disabled by someone: enabled again
	if st := b.Status(); pf.enabled != 1 || !slices.Equal(s.tokens, []string{"1", "1234"}) || !st.Active || st.Error != "" {
		t.Errorf("after re-enable: enabled=%d tokens=%v status=%+v", pf.enabled, s.tokens, st)
	}
	s.checkPF(context.Background()) // anchor no longer reached
	if st := b.Status(); st.Active || !strings.Contains(st.Error, "main ruleset replaced") {
		t.Errorf("after ruleset replaced: %+v", st)
	}
	s.checkPF(context.Background())
	if st := b.Status(); !st.Active {
		t.Errorf("not active again: %+v", st)
	}
}

func TestSessionPause(t *testing.T) {
	ip := netip.MustParseAddr
	prober := &fakeProber{}
	prober.set("en0", "RU")
	eng := policy.New(testConfig(t), prober, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard})
	eng.OnPauseChange(b.Reload)
	nw := &fakeNet{}
	nw.set(netIface{Name: "en0", Index: 4, Flags: net.FlagUp, Addrs: []netip.Addr{ip("192.168.1.10")}})
	pf := &fakePF{tables: map[string][]string{}}
	s := newSession(b, hooks{pf: pf, interfaces: nw.list, watch: 10 * time.Millisecond, settle: 10 * time.Millisecond, resolver: fakeResolver{}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	defer func() { cancel(); <-done }()

	waitFor(t, "blocking rules", func() bool { return strings.Contains(pf.rules(), "block drop out log quick") })
	eng.Pause(0)
	waitFor(t, "no rules while paused", func() bool {
		return !strings.Contains(pf.rules(), "block") && strings.Contains(pf.rules(), "paused")
	})
	eng.Resume()
	waitFor(t, "blocking rules again", func() bool { return strings.Contains(pf.rules(), "block drop out log quick") })
}

func TestSessionAppRedirect(t *testing.T) {
	ip := netip.MustParseAddr
	cfg := testConfig(t) // "terminal": apps [Terminal], example.org
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard, Redirect: Redirect{Port: 51234, PortLo: 40000, PortHi: 41999}})
	utun := netIface{Name: "utun16", Index: 33, Flags: net.FlagUp | net.FlagPointToPoint, Addrs: []netip.Addr{ip("198.18.0.1")}}
	nw := &fakeNet{}
	nw.set(utun)
	pf := &fakePF{tables: map[string][]string{}}
	s := newSession(b, hooks{
		pf: pf, interfaces: nw.list, watch: 10 * time.Millisecond, settle: 10 * time.Millisecond,
		resolver: fakeResolver{"example.org": {ip("192.0.2.10")}},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	defer func() { cancel(); <-done }()

	waitFor(t, "redirect rules loaded", func() bool {
		r := pf.rules()
		return strings.Contains(r, "rdr on lo0 inet proto tcp from any to <ng_apps> -> 127.0.0.1 port 51234") &&
			strings.Contains(r, "198.18.0.1")
	})
	waitFor(t, "app destinations resolved into <ng_apps>", func() bool { return pf.has("ng_apps", "192.0.2.10") })
	eng.DNS().Add("cdn.example.org", []netip.Addr{ip("192.0.2.11")}, time.Minute)
	waitFor(t, "sniffed app destination added", func() bool { return pf.has("ng_apps", "192.0.2.11") })
	if pf.has("ng_r0", "192.0.2.10") || pf.has("ng_r2", "192.0.2.10") {
		t.Error("app rule addresses leaked into an address rule's table")
	}
	st := b.Status()
	if st.Detail["app_redirect"] != "addresses" || len(st.Detail["skipped_rules"].([]string)) != 0 ||
		!slices.Equal(st.Detail["app_rules"].([]string), []string{"terminal"}) {
		t.Errorf("status = %+v", st.Detail)
	}

	// Turned off in the config: back to "skipped".
	cfg2 := testConfig(t)
	cfg2.Firewall.DisableAppRedirect = true
	eng.Update(cfg2)
	b.Reload()
	waitFor(t, "redirect removed", func() bool { return !strings.Contains(pf.rules(), "rdr on") })
	if sk := b.Status().Detail["skipped_rules"].([]string); !slices.Equal(sk, []string{"terminal"}) {
		t.Errorf("skipped = %v", sk)
	}
}

func TestSessionReverifiesSameInterfaceAfterWake(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true}
	cfg.OnUnknownCountry = config.ActionAllow
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard})
	nw := &fakeNet{}
	nw.set(netIface{Name: "utun16", Index: 33, Flags: net.FlagUp | net.FlagPointToPoint,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	pf := &fakePF{tables: map[string][]string{}}
	s := newSession(b, hooks{pf: pf, interfaces: nw.list, settle: 10 * time.Millisecond, resolver: fakeResolver{}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- b.runSession(ctx, s.run) }()
	defer func() { cancel(); <-done }()
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	blocked := func() bool { return strings.Contains(pf.rules(), "block drop out log quick inet to <ng_r0>\n") }

	waitFor(t, "verified tunnel", allowed)
	if err := b.PowerChange(ctx, true); err != nil {
		t.Fatal(err)
	}
	if !blocked() {
		t.Fatal("sleep acknowledged with permissions still installed")
	}
	prober.set("utun16", "")
	if err := b.PowerChange(ctx, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "fresh unknown verdict honoring on_unknown_country", func() bool {
		v := s.view.Load()
		if v != nil {
			for k, verdict := range v.verdicts {
				if k.Iface.Name == "utun16" && verdict.Allow && strings.Contains(verdict.Reason, "allowed by on_unknown_country") {
					return allowed()
				}
			}
		}
		return false
	})

	// A wake without an earlier sleep callback must also flush stale permissions.
	prober.set("utun16", "NL")
	if err := b.PowerChange(ctx, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "fresh blocked verdict after wake without sleep notification", blocked)

}

func TestSessionTimezoneGateUpdatesRules(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.200", Zone: "Europe/Berlin"}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	var ready atomic.Bool
	eng.TimezoneGate = func(config.TimezoneConfig) string {
		if ready.Load() {
			return ""
		}
		return "waiting for timezone"
	}
	b := New(Options{Engine: eng, Logger: discard})
	nw := &fakeNet{}
	nw.set(netIface{Name: "utun16", Index: 33, Flags: net.FlagUp | net.FlagPointToPoint,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	pf := &fakePF{tables: map[string][]string{}}
	s := newSession(b, hooks{pf: pf, interfaces: nw.list, resolver: fakeResolver{}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	defer func() { cancel(); <-done }()
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	blocked := func() bool { return strings.Contains(pf.rules(), "block drop out log quick inet to <ng_r0>\n") }

	waitFor(t, "verified interface with a closed timezone gate", func() bool {
		for _, iface := range b.Status().Detail["interfaces"].([]ifaceStatus) {
			if iface.Name == "utun16" && iface.Country == "DE" {
				return true
			}
		}
		return false
	})
	if !blocked() || allowed() {
		t.Fatal("country verification bypassed the closed gate")
	}
	ready.Store(true)
	b.TimezoneGateChanged()
	waitFor(t, "open timezone gate", allowed)
	ready.Store(false)
	b.TimezoneGateChanged()
	waitFor(t, "closed timezone gate after zone drift", blocked)

	// A German egress that is not one of the configured exits stays blocked.
	other := *cfg
	other.Timezone.ExitIP = "192.0.2.201"
	ready.Store(true)
	eng.Update(&other)
	b.Reload()
	waitFor(t, "new exit settings applied", func() bool {
		v := s.view.Load()
		if v == nil {
			return false
		}
		for k, verdict := range v.verdicts {
			if k.Iface.Name == "utun16" && verdict.Reason == "the traffic path has no verified exit IP from timezone.exit_ip" {
				return true
			}
		}
		return false
	})
	if !blocked() || allowed() {
		t.Fatal("an unlisted exit reopened the check rule")
	}
}

type interceptPF struct {
	*fakePF
	beforeLoad func(context.Context) error
}

func (p *interceptPF) LoadRules(ctx context.Context, ruleset string) error {
	if err := p.beforeLoad(ctx); err != nil {
		return err
	}
	return p.fakePF.LoadRules(ctx, ruleset)
}

func startWakeSession(t *testing.T, eng *policy.Engine, pf pfControl, devs ...netIface) (*Backend, context.Context) {
	t.Helper()
	b := New(Options{Engine: eng, Logger: discard})
	s := newSession(b, hooks{pf: pf, interfaces: func() ([]netIface, error) { return devs, nil },
		resolver: fakeResolver{}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- b.runSession(ctx, s.run) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return b, ctx
}

func TestSleepRevocationInterruptsAndRetriesRuleLoads(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.200", Zone: "Europe/Berlin"}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	var ready atomic.Bool
	ready.Store(true)
	eng.TimezoneGate = func(config.TimezoneConfig) string {
		if ready.Load() {
			return ""
		}
		return "gate closed"
	}
	var armed atomic.Bool
	var attempts atomic.Int32
	started := make(chan struct{})
	retrying := make(chan struct{})
	finish := make(chan struct{})
	pf := &interceptPF{fakePF: &fakePF{tables: map[string][]string{}}, beforeLoad: func(ctx context.Context) error {
		if !armed.Load() {
			return nil
		}
		switch attempts.Add(1) {
		case 1:
			close(started)
			<-ctx.Done()
			return ctx.Err()
		case 2:
			return errors.New("temporary load failure")
		case 3:
			close(retrying)
			select {
			case <-finish:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	waitFor(t, "verified tunnel", allowed)
	armed.Store(true)
	ready.Store(false)
	b.TimezoneGateChanged()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("ordinary load did not start")
	}
	result := make(chan error, 1)
	go func() { result <- b.PowerChange(ctx, true) }()
	select {
	case <-retrying:
	case <-ctx.Done():
		t.Fatal("sleep did not interrupt the ordinary load and retry the failed revoke")
	}
	if !allowed() {
		t.Fatal("test did not keep actual permissions installed during delayed load")
	}
	select {
	case err := <-result:
		t.Fatalf("sleep acknowledged before load completed: %v", err)
	default:
	}
	close(finish)
	if err := <-result; err != nil || allowed() {
		t.Fatalf("sleep completed with err %v, permissions open = %v", err, allowed())
	}
}

func TestWakeClosesRulesAfterUnconfirmedSleep(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	var fail atomic.Bool
	pf := &interceptPF{fakePF: &fakePF{tables: map[string][]string{}}, beforeLoad: func(context.Context) error {
		if fail.Load() {
			return errors.New("cannot close rules")
		}
		return nil
	}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	waitFor(t, "verified tunnel", allowed)
	fail.Store(true)
	deadline, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	if err := b.PowerChange(deadline, true); !errors.Is(err, context.DeadlineExceeded) || !allowed() {
		t.Fatalf("unconfirmed sleep load: error %v, prior permissions installed = %v", err, allowed())
	}
	prober.set("utun16", "NL")
	fail.Store(false)
	if err := b.PowerChange(ctx, false); err != nil || allowed() {
		t.Fatalf("wake did not close the old rules: error %v, old permissions installed = %v", err, allowed())
	}
}

type slowFamilyProber struct {
	*fakeProber
	release chan struct{}
}

func (p *slowFamilyProber) Interface(ctx context.Context, iface string, family int) (egress.Info, error) {
	if family == 6 {
		select {
		case <-p.release:
		case <-ctx.Done():
			return egress.Info{}, ctx.Err()
		}
	}
	return p.fakeProber.Interface(ctx, iface, family)
}

func TestWakeAppliesReadyIPv4WhileIPv6IsPending(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true}
	prober := &slowFamilyProber{fakeProber: &fakeProber{}, release: make(chan struct{})}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	pf := &fakePF{tables: map[string][]string{}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")}})
	allowed4 := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	allowed6 := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet6 to <ng_r0>") }
	waitFor(t, "initial IPv4 verdict", allowed4)
	if err := b.PowerChange(ctx, true); err != nil || allowed4() {
		t.Fatalf("sleep did not revoke IPv4: %v", err)
	}
	if err := b.PowerChange(ctx, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "fresh IPv4 verdict while IPv6 is still probing", allowed4)
	if allowed6() {
		t.Fatal("IPv6 opened without a verdict")
	}
	close(prober.release)
	waitFor(t, "fresh IPv6 verdict", allowed6)
}

func TestGateOffEndsFastRecoveryAfterFirstVerdictRound(t *testing.T) {
	cfg := testConfig(t)
	eng := policy.New(cfg, &fakeProber{}, nil, nil, discard)
	b := New(Options{Engine: eng, Logger: discard})
	s := newSession(b, hooks{pf: &fakePF{tables: map[string][]string{}}})
	s.cfg, s.retryUntil, s.verdictBusy = cfg, time.Now().Add(wakeRetryWindow), true
	s.settleTimer = time.NewTimer(time.Hour)
	defer s.settleTimer.Stop()
	s.settleTimer.Stop()
	s.onVerdicts(context.Background(), verdictResult{cgen: s.cgen, done: true})
	if !s.retryUntil.IsZero() {
		t.Fatal("gate off: continued fast recovery despite a complete verdict round")
	}
}

func TestRouteChangeDiscardsPreviouslyAllowedInterfaceVerdicts(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	pf := &fakePF{tables: map[string][]string{}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	waitFor(t, "verified tunnel", allowed)
	prober.set("utun16", "NL")
	if err := b.RouteChanged(ctx, "", 0); err != nil || allowed() {
		t.Fatalf("changed default route retained prior permissions: error %v, open = %v", err, allowed())
	}
}

type retryFamilyProber struct {
	fallback6 bool
	*fakeProber
	woke   atomic.Bool
	calls4 atomic.Int32
	calls6 atomic.Int32
}

func (p *retryFamilyProber) Interface(ctx context.Context, iface string, family int) (egress.Info, error) {
	if p.woke.Load() {
		if family == 6 {
			if p.calls6.Add(1) == 1 && p.fallback6 {
				return p.fakeProber.Interface(ctx, iface, 4)
			}
		} else if p.calls4.Add(1) == 1 && !p.fallback6 {
			return egress.Info{}, errors.New("IPv4 tunnel is still settling")
		}
	}
	info, err := p.fakeProber.Interface(ctx, iface, family)
	if family == 6 {
		info.PublicIP = netip.MustParseAddr("2001:db8::200")
	}
	return info, err
}

func TestWakeRetriesFailedIPv4WhileIPv6IsAllowed(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{
		Mode: "apply", Gate: true, ExitIP: "192.0.2.200, 2001:db8::200", Zone: "Europe/Berlin",
	}
	prober := &retryFamilyProber{fakeProber: &fakeProber{}}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	eng.TimezoneGate = func(config.TimezoneConfig) string { return "" }
	pf := &fakePF{tables: map[string][]string{}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")}})
	allowed4 := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	allowed6 := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet6 to <ng_r0>") }
	waitFor(t, "initial verdicts", func() bool { return allowed4() && allowed6() })
	if err := b.PowerChange(ctx, true); err != nil {
		t.Fatal(err)
	}
	prober.woke.Store(true)
	if err := b.PowerChange(ctx, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "IPv6 after wake", allowed6)
	waitFor(t, "fast IPv4 retry after wake", allowed4)
	if n4, n6 := prober.calls4.Load(), prober.calls6.Load(); n4 != 2 || n6 != 1 {
		t.Fatalf("IPv4 calls = %d, IPv6 calls = %d; only failed IPv4 should retry", n4, n6)
	}
}

func TestSleepGateDisabledByReloadResumesFirewallVerdicts(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.200", Zone: "Europe/Berlin"}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	pf := &fakePF{tables: map[string][]string{}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	waitFor(t, "initial verdict", allowed)
	if err := b.PowerChange(ctx, true); err != nil || allowed() {
		t.Fatalf("sleep revocation: error %v, open = %v", err, allowed())
	}

	eng.Update(testConfig(t))
	b.Reload()
	// The daemon will not send PowerChange to pf for this configuration.
	waitFor(t, "plain check verdict after disabling the gate", allowed)
}

func TestWakeRetriesIPv6AfterIPv4Fallback(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{
		Mode: "apply", Gate: true, ExitIP: "192.0.2.200, 2001:db8::200", Zone: "Europe/Berlin",
	}
	prober := &retryFamilyProber{fakeProber: &fakeProber{}, fallback6: true}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	eng.TimezoneGate = func(config.TimezoneConfig) string { return "" }
	pf := &fakePF{tables: map[string][]string{}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")}})
	allowed6 := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet6 to <ng_r0>") }
	waitFor(t, "initial IPv6 verdict", allowed6)
	if err := b.PowerChange(ctx, true); err != nil {
		t.Fatal(err)
	}
	prober.woke.Store(true)
	if err := b.PowerChange(ctx, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "fast IPv6 retry after IPv4 fallback", allowed6)
	if got := prober.calls6.Load(); got != 2 {
		t.Fatalf("IPv6 path: got %d attempts, want 2", got)
	}
}

func TestLateSleepAfterGateOffReloadKeepsFirewallOpen(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.200", Zone: "Europe/Berlin"}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	pf := &fakePF{tables: map[string][]string{}}
	b, ctx := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	waitFor(t, "initial verdict", allowed)
	// The power handler reads gate=true, then pf applies the config with gate off.
	if !eng.Config().Timezone.GateEnabled() {
		t.Fatal("expected the daemon to enqueue a sleep event")
	}
	next := testConfig(t)
	next.Rules[0].Name = "reloaded"
	eng.Update(next)
	b.Reload()
	waitFor(t, "gate-off config applied", func() bool {
		rules := b.Status().Detail["rules"].([]ruleStatus)
		return len(rules) > 0 && rules[0].Name == "reloaded" && allowed()
	})
	if err := b.PowerChange(ctx, true); err != nil || !allowed() {
		t.Fatalf("late sleep closed gate-off check rules: error %v, open = %v", err, allowed())
	}
}

func TestRouteChangeRevokesOnlyAffectedInterfaceFamily(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true}
	prober := &fakeProber{}
	prober.set("utun16", "DE")
	prober.set("utun17", "DE")
	eng := policy.New(cfg, prober, nil, nil, discard)
	pf := &fakePF{tables: map[string][]string{}}
	var capture atomic.Bool
	closed := make(chan string, 1)
	hooked := &routeTestPF{fakePF: pf, capture: &capture, closed: closed}
	b, ctx := startWakeSession(t, eng, hooked,
		netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")}},
		netIface{Name: "utun17", Index: 34, Flags: net.FlagUp,
			Addrs: []netip.Addr{netip.MustParseAddr("2001:db8::2")}},
	)
	allowed := func(iface, family string) bool {
		return strings.Contains(pf.rules(), "pass out on "+iface+" "+family+" to <ng_r0>")
	}
	waitFor(t, "initial verdicts", func() bool {
		return allowed("utun16", "inet") && allowed("utun16", "inet6") && allowed("utun17", "inet6")
	})
	// Capture the priority rewrite, before any fresh verdict can be applied.
	capture.Store(true)
	if err := b.RouteChanged(ctx, "utun16", 6); err != nil {
		t.Fatal(err)
	}
	var closedRules string
	select {
	case closedRules = <-closed:
	case <-ctx.Done():
		t.Fatal("route change did not rewrite the firewall rules")
	}
	if !strings.Contains(closedRules, "pass out on utun17 inet6 to <ng_r0>") ||
		!strings.Contains(closedRules, "pass out on utun16 inet to <ng_r0>") ||
		strings.Contains(closedRules, "pass out on utun16 inet6 to <ng_r0>") {
		t.Fatalf("route change did not isolate the affected IPv6 tunnel:\n%s", closedRules)
	}
}

type routeTestPF struct {
	*fakePF
	capture *atomic.Bool
	closed  chan string
}

func (p *routeTestPF) LoadRules(ctx context.Context, ruleset string) error {
	if p.capture.Swap(false) {
		p.closed <- ruleset
	}
	return p.fakePF.LoadRules(ctx, ruleset)
}

func TestGateOpeningReprobesPathsThatFailedEarlier(t *testing.T) {
	cfg := testConfig(t)
	cfg.Timezone = config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.200", Zone: "Europe/Berlin"}
	prober := &fakeProber{} // the tunnel passes no traffic yet: every probe fails
	eng := policy.New(cfg, prober, nil, nil, discard)
	var reason atomic.Pointer[string]
	waiting := "waiting for a verified VPN exit"
	reason.Store(&waiting)
	eng.TimezoneGate = func(config.TimezoneConfig) string { return *reason.Load() }
	pf := &fakePF{tables: map[string][]string{}}
	b, _ := startWakeSession(t, eng, pf, netIface{Name: "utun16", Index: 33, Flags: net.FlagUp,
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}})
	allowed := func() bool { return strings.Contains(pf.rules(), "pass out on utun16 inet to <ng_r0>") }
	waitFor(t, "closed rules", func() bool { return strings.Contains(pf.rules(), "ng_r0") })
	time.Sleep(100 * time.Millisecond) // let the failed verdict round finish
	if allowed() {
		t.Fatal("check traffic allowed while every probe fails")
	}

	// Later the tunnel recovers and the daemon confirms the exit and zone.
	prober.set("utun16", "DE")
	open := ""
	reason.Store(&open)
	b.TimezoneGateChanged()
	waitFor(t, "fresh verdict once the gate opens (not the minute re-verification)", allowed)
}
