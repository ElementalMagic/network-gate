// Package policy decides whether an outgoing connection may proceed: it
// matches the destination (and the program making it) against the configured
// rules and, for "check" rules, verifies the country the destination would
// see us coming from.
package policy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"netgate/internal/config"
	"netgate/internal/dnsmap"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/geo"
	"netgate/internal/procinfo"
	"netgate/internal/proxy"
	"netgate/internal/rules"
)

// Prober is the subset of *egress.Prober the engine needs.
type Prober interface {
	Visible(ctx context.Context, dst netip.Addr) (egress.Info, error)
	Interface(ctx context.Context, iface string, family int) (egress.Info, error)
	// Proxy: what servers see for traffic relayed by a local proxy.
	Proxy(ctx context.Context, proxyURL string) (egress.Info, error)
	Source(ctx context.Context) (egress.Info, error)
	SourceCached() (egress.Info, bool)
}

// Resolver is satisfied by *net.Resolver.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Engine struct {
	cfg    atomic.Pointer[config.Config]
	prober Prober
	db     geo.CountryDB // may be nil
	events *eventlog.Writer
	log    *slog.Logger
	dns    *dnsmap.Map
	pause  pauser

	// TimezoneGate reports why the macOS guard is closed, or an empty string
	// when it is open. It is installed before the daemon starts its backends.
	TimezoneGate func(config.TimezoneConfig) string
	Resolver     Resolver
	// ProcessLookup finds the process that owns a local socket endpoint; the
	// proxy uses it to attribute client connections. nil disables lookups.
	ProcessLookup func(proto string, local netip.AddrPort) (*procinfo.Process, error)
}

func New(cfg *config.Config, prober Prober, db geo.CountryDB, events *eventlog.Writer, log *slog.Logger) *Engine {
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{
		prober: prober, db: db, events: events, log: log, dns: dnsmap.New(),
		Resolver: net.DefaultResolver, ProcessLookup: procinfo.OwnerOf,
	}
	e.cfg.Store(cfg)
	return e
}

// Update swaps in a new configuration (hot reload).
func (e *Engine) Update(cfg *config.Config) { e.cfg.Store(cfg) }

func (e *Engine) Config() *config.Config { return e.cfg.Load() }

func (e *Engine) TimezoneGateReason(cfg config.TimezoneConfig) string {
	if e.TimezoneGate == nil || !cfg.GateEnabled() {
		return ""
	}
	return e.TimezoneGate(cfg)
}

func (e *Engine) TimezoneExitReason(cfg config.TimezoneConfig, info *egress.Info, family int) string {
	if e.TimezoneGate == nil || !cfg.GateEnabled() {
		return ""
	}
	if info == nil || (family != 0 && info.Family != family) || !cfg.MatchesExit(info.PublicIP) {
		return "the traffic path has no verified exit IP from timezone.exit_ip"
	}
	return ""
}

// DNS is the shared domain↔IP map fed by sniffers and by the engine's own lookups.
func (e *Engine) DNS() *dnsmap.Map { return e.dns }

// Request describes one connection attempt from any backend.
type Request struct {
	Backend string // "proxy", "pf", "windivert", "check"
	Proto   string // proxy: http | connect | socks5; packet backends: tcp | udp
	Client  string // local endpoint of the connecting socket, if known
	Host    string // domain name or IP literal
	Port    uint16
	// Hosts are extra names known for an IP-literal Host (TLS SNI, DNS map).
	Hosts   []string
	Process *procinfo.Process // nil if unknown
	// Via is the URL of a local proxy ("http://127.0.0.1:10809") the
	// program asked to connect to Host: the destination sees the proxy's
	// exit, so that is what the country check probes.
	Via     string
	LocalIP netip.Addr // source address the macOS relay must bind to
}

// TargetCheck is the country check result for one destination address.
type TargetCheck struct {
	IP      netip.Addr   `json:"ip"`
	Pass    bool         `json:"pass"`
	Reason  string       `json:"reason"`
	Visible *egress.Info `json:"visible,omitempty"`
	Source  *egress.Info `json:"source,omitempty"`
}

// Result is the full evaluation of one connection attempt.
type Result struct {
	Allow   bool           `json:"allow"`
	Targets []netip.Addr   `json:"targets"`
	Reason  string         `json:"reason"`
	Watched bool           `json:"watched"` // matched a rule, or default_action is not "allow"
	Checks  []TargetCheck  `json:"checks,omitempty"`
	Event   eventlog.Event `json:"event"`
}

// Decide implements proxy.Decider.
func (e *Engine) Decide(ctx context.Context, r proxy.Request) proxy.Decision {
	req := Request{Backend: "proxy", Proto: r.Proto, Client: r.Client, Host: r.Host, Port: r.Port}
	if e.Config().HasAppRules() {
		req.Process = e.lookupClient(r.Client)
	}
	res := e.Evaluate(ctx, req)
	if req.Process == nil && res.Watched {
		// Attribute logged connections even when no rule needs the process.
		e.setProcess(&res.Event, e.lookupClient(r.Client))
	}
	e.record(res.Event, res.Watched)
	return proxy.Decision{Allow: res.Allow, Targets: res.Targets, Reason: res.Reason,
		Check: res.Event.Action == config.ActionCheck, Control: e.dialControl(res, netip.Addr{})}
}

// Flow is a connection seen by a packet-level backend: the destination is
// already an IP address.
type Flow struct {
	Backend string // "pf", "windivert"
	Proto   string // "tcp" | "udp"
	Src     netip.AddrPort
	Dst     netip.AddrPort
	Hosts   []string // names known for Dst besides the DNS map (e.g. TLS SNI)
	Process *procinfo.Process

	// A flow to a local proxy (a VPN app in "system proxy" mode): Dst is
	// the proxy, which was asked to connect to Host:Port.
	Via        string // the proxy's URL, e.g. "http://127.0.0.1:10809"
	Host       string
	Port       uint16
	ProxyProto string // "connect", "http", "socks5" or "socks4"
}

type FlowVerdict struct {
	Allow   bool                                    `json:"allow"`
	Reason  string                                  `json:"reason"`
	Rule    string                                  `json:"rule,omitempty"`
	Check   bool                                    `json:"-"`
	Control func(netip.Addr, syscall.RawConn) error `json:"-"`
}

// DecideFlow evaluates and records one flow from a packet-level backend.
func (e *Engine) DecideFlow(ctx context.Context, f Flow) FlowVerdict {
	req := flowRequest(f)
	res := e.Evaluate(ctx, req)
	e.record(res.Event, res.Watched)
	v := FlowVerdict{Allow: res.Allow, Reason: res.Reason, Rule: res.Event.Rule, Check: res.Event.Action == config.ActionCheck}
	if f.Backend == "redirect" {
		v.Control = e.dialControl(res, req.LocalIP)
	}
	return v
}

// RecheckFlow re-evaluates a flow that already has a verdict (backends call
// it periodically for open connections). It records an event only when the
// verdict changes, e.g. because the VPN now exits in another country.
func (e *Engine) RecheckFlow(ctx context.Context, f Flow, wasAllowed bool) FlowVerdict {
	res := e.Evaluate(ctx, flowRequest(f))
	if res.Allow != wasAllowed && ctx.Err() == nil {
		res.Event.Reason = "verdict changed for an open connection: " + res.Event.Reason
		e.record(res.Event, true)
	}
	return FlowVerdict{Allow: res.Allow, Reason: res.Reason, Rule: res.Event.Rule}
}

// Re-check the current gate and the specific path before the kernel starts
// the TCP handshake. Pin its socket so it cannot migrate to an unchecked path.
func (e *Engine) dialControl(res Result, local netip.Addr) func(netip.Addr, syscall.RawConn) error {
	if e.TimezoneGate == nil || !res.Allow || res.Event.Action != config.ActionCheck {
		return nil
	}
	return func(ip netip.Addr, raw syscall.RawConn) error {
		cfg := e.Config().Timezone
		if !cfg.GateEnabled() {
			return nil
		}
		if reason := e.TimezoneGateReason(cfg); reason != "" {
			return fmt.Errorf("%s", reason)
		}
		for _, tc := range res.Checks {
			if tc.IP != ip || !tc.Pass || tc.Visible == nil {
				continue
			}
			var iface string
			var err error
			if local.IsValid() {
				iface, err = egress.InterfaceForAddr(local)
			} else {
				iface, _, err = egress.RouteFor(ip)
			}
			if err != nil || iface != tc.Visible.Interface || !cfg.MatchesExit(tc.Visible.PublicIP) {
				break
			}
			return egress.BindSocket(iface, ip, raw)
		}
		return fmt.Errorf("traffic path changed during the check")
	}
}

func flowRequest(f Flow) Request {
	req := Request{
		Backend: f.Backend, Proto: f.Proto, Host: f.Dst.Addr().Unmap().String(), Port: f.Dst.Port(),
		Hosts: f.Hosts, Process: f.Process,
	}
	if f.Src.IsValid() {
		req.Client = f.Src.String()
		if f.Backend == "redirect" {
			req.LocalIP = f.Src.Addr()
		}
	}
	if f.Via != "" {
		req.Host, req.Port, req.Via, req.Hosts = f.Host, f.Port, f.Via, nil
		if f.ProxyProto != "" {
			req.Proto = f.ProxyProto
		}
	}
	return req
}

// Evaluate computes the verdict without logging it.
func (e *Engine) Evaluate(ctx context.Context, r Request) (res Result) {
	start := time.Now()
	cfg := e.cfg.Load()
	host := rules.NormalizeHost(r.Host)
	ev := &res.Event
	*ev = eventlog.Event{Time: start.UTC(), Backend: r.Backend, Proto: r.Proto, Client: r.Client, Host: host, Port: r.Port}
	e.setProcess(ev, r.Process)
	defer func() {
		ev.Verdict = eventlog.VerdictBlock
		if res.Allow {
			ev.Verdict = eventlog.VerdictAllow
		}
		if ev.Verdict == eventlog.VerdictBlock && len(res.Checks) == 0 && ev.Action != config.ActionBlock && ev.Action != config.ActionCheck {
			ev.Verdict = eventlog.VerdictError
		}
		ev.Reason = res.Reason
		if e.db != nil && ev.DestIP != "" {
			ev.DestCountry, _ = e.db.Country(netip.MustParseAddr(ev.DestIP))
		}
		ev.DecisionMs = float64(time.Since(start).Microseconds()) / 1000
	}()

	var ips []netip.Addr
	var dnsErr error
	if r.Via != "" {
		// The proxy resolves the name itself; a local lookup only serves
		// rules with addresses and must not block the connection.
		ips = e.resolveQuietly(ctx, host, hasAddressRules(cfg))
	} else {
		ips, dnsErr = e.resolve(ctx, host)
	}
	names := []string{host}
	if len(ips) == 1 && ips[0].String() == host {
		// IP literal: learn which names it belongs to.
		names = append(slices.Clone(r.Hosts), e.dns.Hosts(ips[0])...)
		if len(names) > 0 {
			ev.Host = names[0]
		}
	}

	if e.PauseState().Paused {
		ev.Rule, ev.Action = "pause", config.ActionAllow
		if dnsErr != nil {
			res.Reason = "dns lookup failed: " + dnsErr.Error()
			return res
		}
		if len(ips) > 0 {
			ev.DestIP = ips[0].String()
		}
		res.Allow, res.Targets, res.Reason = true, ips, "protection is paused"
		return res
	}

	if !cfg.Firewall.AllowBrowserDoH && isBrowser(r.Process) && isDoHEndpoint(names, ips, r.Port) {
		ev.Rule, ev.Action, res.Watched = "browser-doh", config.ActionBlock, true
		if len(ips) > 0 {
			ev.DestIP = ips[0].String()
		}
		res.Reason = "browser's own DNS-over-HTTPS is blocked so it falls back to the system DNS netgate can see (firewall.allow_browser_doh)"
		return res
	}

	rule, action := e.match(cfg, names, ips, r.Process)
	ev.Action = action
	if rule != nil && len(names) > 1 {
		// Show the name the rule is about ("openai.com"), not a CDN alias.
		if i := slices.IndexFunc(names, rule.Matcher.MatchHost); i >= 0 {
			ev.Host = names[i]
		}
	}
	countries, check := cfg.ExpectedCountries, config.CheckVisible
	if rule != nil {
		ev.Rule = rule.Name
		countries, check = cfg.RuleCountries(rule), rule.Check
	}
	res.Watched = rule != nil || cfg.DefaultAction != config.ActionAllow
	if action == config.ActionCheck {
		ev.AllowedCountries = countries
	}

	if dnsErr != nil {
		res.Reason = "dns lookup failed: " + dnsErr.Error()
		if action == config.ActionCheck {
			res.Reason += " (cannot verify country)"
		}
		return res
	}
	if len(ips) > 0 {
		ev.DestIP = ips[0].String()
	}

	switch action {
	case config.ActionAllow:
		res.Allow, res.Targets = true, ips
		res.Reason = "allowed by " + ruleLabel(rule)
	case config.ActionBlock:
		res.Reason = "blocked by " + ruleLabel(rule)
	case config.ActionCheck:
		if res.Reason = e.TimezoneGateReason(cfg.Timezone); res.Reason != "" {
			return res
		}
		targets := ips
		if r.Via != "" {
			// Every address leaves through the same proxy exit.
			targets = []netip.Addr{netip.Addr{}}
			if len(ips) > 0 {
				targets = ips[:1]
			}
		}
		for _, ip := range targets {
			tc := e.checkTarget(ctx, cfg, ip, r.Via, r.LocalIP, countries, check)
			res.Checks = append(res.Checks, tc)
			if tc.Pass && ip.IsValid() {
				res.Targets = append(res.Targets, ip)
			}
		}
		if r.Via != "" && res.Checks[0].Pass {
			res.Targets = ips
		}
		// Describe the first passing target, or the first failing one.
		shown := res.Checks[0]
		if i := slices.IndexFunc(res.Checks, func(tc TargetCheck) bool { return tc.Pass }); i >= 0 {
			res.Allow = true
			shown = res.Checks[i]
		}
		res.Reason = shown.Reason
		if res.Allow && e.TimezoneGate != nil {
			current := e.Config().Timezone
			reason := e.TimezoneGateReason(current)
			if reason == "" && current.GateEnabled() && current != cfg.Timezone {
				reason = "timezone settings changed during the check"
			}
			if reason != "" {
				res.Allow, res.Targets, res.Reason = false, nil, reason
			}
		}
		if r.Via == "" && len(res.Targets) > 0 && len(res.Targets) < len(ips) {
			res.Reason += fmt.Sprintf(" (%d of %d addresses blocked)", len(ips)-len(res.Targets), len(ips))
		}
		if shown.IP.IsValid() {
			ev.DestIP = shown.IP.String()
		}
		fillCountries(ev, shown.Visible, shown.Source)
	}
	return res
}

// InterfaceVerdict tells whether traffic matched by rule may leave through
// iface for the given address family (4 or 6). The pf backend uses it to
// decide, per interface, whether a rule's destinations are reachable.
func (e *Engine) InterfaceVerdict(ctx context.Context, rule *config.Rule, iface string, family int) (allow bool, reason string, visible *egress.Info, probed bool) {
	cfg := e.cfg.Load()
	switch rule.Action {
	case config.ActionAllow:
		return true, "allowed by rule " + rule.Name, nil, true
	case config.ActionBlock:
		return false, "blocked by rule " + rule.Name, nil, true
	}
	var vis, src *egress.Info
	var visErr, srcErr error
	gated := e.TimezoneGate != nil && cfg.Timezone.GateEnabled()
	needVisible := gated || rule.Check == config.CheckVisible || rule.Check == config.CheckBoth
	needSource := rule.Check == config.CheckSource || rule.Check == config.CheckBoth
	if needVisible {
		var info egress.Info
		if info, visErr = e.prober.Interface(ctx, iface, family); visErr == nil {
			vis = &info
		}
	}
	if needSource {
		var info egress.Info
		if info, srcErr = e.prober.Source(ctx); srcErr == nil {
			src = &info
		}
	}
	allow, reason = verdict(cfg, cfg.RuleCountries(rule), rule.Check, vis, visErr, src, srcErr, gated)
	// A completed lookup can still produce a denied verdict. With the gate
	// on, a fallback answer does not complete verification of this path.
	probed = (!needVisible || vis != nil && (!gated || vis.Family == family)) && (!needSource || src != nil)
	return allow, reason, vis, probed
}

// Record writes an event produced by a backend (e.g. a block seen on pflog)
// to the event log and console.
func (e *Engine) Record(ev eventlog.Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	if e.db != nil && ev.DestCountry == "" && ev.DestIP != "" {
		if ip, err := netip.ParseAddr(ev.DestIP); err == nil {
			ev.DestCountry, _ = e.db.Country(ip)
		}
	}
	e.record(ev, true)
}

func (e *Engine) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	ips, err := e.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip = ip.Unmap(); !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	e.dns.Add(host, out, 0)
	// The proxy dials sequentially, so try IPv4 first: broken IPv6 would
	// otherwise cost a full dial timeout on every connection.
	slices.SortStableFunc(out, func(a, b netip.Addr) int {
		switch {
		case a.Is4() && !b.Is4():
			return -1
		case !a.Is4() && b.Is4():
			return 1
		}
		return 0
	})
	return out, nil
}

// resolveQuietly looks host up briefly (if lookup) for matching rules by
// address; a name that does not resolve here (the proxy resolves it) yields
// no addresses.
func (e *Engine) resolveQuietly(ctx context.Context, host string, lookup bool) []netip.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}
	}
	if !lookup {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, quietResolveTimeout)
	defer cancel()
	ips, err := e.resolve(ctx, host)
	if err != nil {
		e.log.Debug("lookup for a proxied connection failed; matching by name only", "host", host, "err", err)
		return nil
	}
	return ips
}

// hasAddressRules reports whether any rule lists IP addresses or ranges.
func hasAddressRules(cfg *config.Config) bool {
	return slices.ContainsFunc(cfg.Rules, func(r config.Rule) bool { return r.Matcher != nil && r.Matcher.HasPrefixes() })
}

// Lenient reports whether nothing is being enforced: protection is paused,
// or no rule exists and default_action is allow. Backends then need not cut
// connections they cannot check.
func (e *Engine) Lenient() bool {
	if e.PauseState().Paused {
		return true
	}
	cfg := e.cfg.Load()
	return len(cfg.Rules) == 0 && cfg.DefaultAction == config.ActionAllow
}

// quietResolveTimeout bounds resolveQuietly: proxied connections wait for it.
const quietResolveTimeout = 1500 * time.Millisecond

// match returns the first rule that applies to the program and matches any of
// the destination names or addresses (nil if none), and the action to apply.
func (e *Engine) match(cfg *config.Config, names []string, ips []netip.Addr, proc *procinfo.Process) (*config.Rule, string) {
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if len(r.Apps) > 0 && !proc.Matches(r.Apps) {
			continue
		}
		if r.AllDestinations() ||
			slices.ContainsFunc(names, r.Matcher.MatchHost) ||
			slices.ContainsFunc(ips, r.Matcher.MatchIP) {
			return r, r.Action
		}
	}
	// Destinations on the local machine/network never leave through the
	// uplink, so the country check does not apply to them.
	if len(ips) > 0 && !slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !isLocal(ip) }) {
		return nil, config.ActionAllow
	}
	return nil, cfg.DefaultAction
}

// checkTarget verifies the countries for one destination address; via is the
// local proxy the connection goes through ("" for none), and then ip may be
// unknown.
func (e *Engine) checkTarget(ctx context.Context, cfg *config.Config, ip netip.Addr, via string, local netip.Addr, countries []string, check string) TargetCheck {
	tc := TargetCheck{IP: ip}
	var visErr, srcErr error
	gated := e.TimezoneGate != nil && cfg.Timezone.GateEnabled()
	if gated || check == config.CheckVisible || check == config.CheckBoth {
		var info egress.Info
		if via != "" {
			info, visErr = e.prober.Proxy(ctx, via)
		} else if gated && local.IsValid() {
			var iface string
			iface, visErr = egress.InterfaceForAddr(local)
			if visErr == nil {
				family := 4
				if ip.Is6() {
					family = 6
				}
				info, visErr = e.prober.Interface(ctx, iface, family)
			}
		} else {
			info, visErr = e.prober.Visible(ctx, ip)
		}
		if visErr == nil {
			tc.Visible = &info
		}
	}
	if check == config.CheckSource || check == config.CheckBoth {
		var info egress.Info
		if info, srcErr = e.prober.Source(ctx); srcErr == nil {
			tc.Source = &info
		}
	}
	tc.Pass, tc.Reason = verdict(cfg, countries, check, tc.Visible, visErr, tc.Source, srcErr, gated)
	family := 0 // a local proxy chooses its own address family
	if via == "" {
		family = 4
		if ip.Is6() {
			family = 6
		}
	}
	if reason := e.TimezoneExitReason(cfg.Timezone, tc.Visible, family); reason != "" {
		tc.Pass, tc.Reason = false, reason
	}
	if tc.Source == nil && check == config.CheckVisible {
		if info, ok := e.prober.SourceCached(); ok {
			tc.Source = &info // informational only
		}
	}
	return tc
}

// verdict applies the country rules to already-probed egress information.
func verdict(cfg *config.Config, countries []string, check string, vis *egress.Info, visErr error, src *egress.Info, srcErr error, requireKnown bool) (bool, string) {
	pass := true
	var failed, passed []string
	verify := func(kind string, info *egress.Info, err error) {
		switch {
		case err != nil || info == nil || info.Country == "":
			why := kind + " country unknown"
			if err != nil {
				why += ": " + err.Error()
			} else if info != nil {
				why += fmt.Sprintf(" (%s via %s)", info.PublicIP, info.Interface)
			}
			if !requireKnown && cfg.OnUnknownCountry == config.ActionAllow {
				passed = append(passed, why+", allowed by on_unknown_country")
				return
			}
			pass = false
			failed = append(failed, why)
		case !slices.Contains(countries, info.Country):
			pass = false
			failed = append(failed, fmt.Sprintf("%s country %s (%s via %s) is not in [%s]", kind, info.Country, info.PublicIP, info.Interface, strings.Join(countries, ",")))
		case cfg.Geo.Strict && (info.ProviderCountry != "" && !slices.Contains(countries, info.ProviderCountry) ||
			info.DBCountry != "" && !slices.Contains(countries, info.DBCountry)):
			pass = false
			failed = append(failed, fmt.Sprintf("%s country is %s by the IP service but %s by the offline database (%s via %s); geo.strict requires both in [%s]",
				kind, orDash(info.ProviderCountry), orDash(info.DBCountry), info.PublicIP, info.Interface, strings.Join(countries, ",")))
		default:
			passed = append(passed, fmt.Sprintf("%s country %s (%s via %s) is allowed", kind, info.Country, info.PublicIP, info.Interface))
		}
	}
	if check == config.CheckVisible || check == config.CheckBoth {
		verify("visible", vis, visErr)
	}
	if check == config.CheckSource || check == config.CheckBoth {
		verify("source", src, srcErr)
	}
	return pass, strings.Join(append(failed, passed...), "; ")
}

func fillCountries(ev *eventlog.Event, vis, src *egress.Info) {
	if vis != nil {
		ev.Interface, ev.VisibleCountry = vis.Interface, vis.Country
		for _, alt := range []string{vis.ProviderCountry, vis.DBCountry} {
			if alt != "" && alt != vis.Country {
				ev.VisibleCountryAlt = alt
			}
		}
		if vis.PublicIP.IsValid() {
			ev.VisibleIP = vis.PublicIP.String()
		}
	}
	if src != nil {
		ev.SourceInterface, ev.SourceCountry = src.Interface, src.Country
		if src.PublicIP.IsValid() {
			ev.SourceIP = src.PublicIP.String()
		}
	}
}

func (e *Engine) lookupClient(client string) *procinfo.Process {
	if e.ProcessLookup == nil {
		return nil
	}
	ap, err := netip.ParseAddrPort(client)
	if err != nil {
		return nil
	}
	p, err := e.ProcessLookup("tcp", ap)
	if err != nil {
		e.log.Debug("process lookup failed", "client", client, "err", err)
		return nil
	}
	return p
}

func (e *Engine) setProcess(ev *eventlog.Event, p *procinfo.Process) {
	if p == nil {
		return
	}
	ev.PID, ev.Process, ev.ProcessPath, ev.ProcessChain = p.PID, p.Name, p.Path, p.Chain()
}

func (e *Engine) record(ev eventlog.Event, watched bool) {
	cfg := e.cfg.Load()
	var write bool
	switch ev.Verdict {
	case eventlog.VerdictBlock:
		write = true
	case eventlog.VerdictError:
		write = watched || cfg.Log.Allowed == config.LogAllowedAll
	case eventlog.VerdictAllow:
		write = cfg.Log.Allowed == config.LogAllowedAll || cfg.Log.Allowed == config.LogAllowedWatched && watched
	}
	if write && e.events != nil {
		if err := e.events.Write(ev); err != nil {
			e.log.Error("event log write failed", "err", err)
		}
	}

	attrs := []any{"host", ev.Host, "port", ev.Port, "proto", ev.Proto}
	if ev.Backend != "" && ev.Backend != "proxy" {
		attrs = append(attrs, "backend", ev.Backend)
	}
	if ev.ProcessChain != "" {
		attrs = append(attrs, "process", ev.ProcessChain)
	}
	if ev.Rule != "" {
		attrs = append(attrs, "rule", ev.Rule)
	}
	if ev.VisibleCountry != "" {
		attrs = append(attrs, "visible", ev.VisibleCountry+" "+ev.VisibleIP+" via "+ev.Interface)
	}
	if ev.SourceCountry != "" {
		attrs = append(attrs, "source", ev.SourceCountry+" "+ev.SourceIP)
	}
	attrs = append(attrs, "reason", ev.Reason)
	switch {
	case ev.Verdict == eventlog.VerdictBlock:
		e.log.Warn("BLOCK", attrs...)
	case ev.Verdict == eventlog.VerdictError && watched:
		e.log.Warn("ERROR", attrs...)
	case watched:
		e.log.Info("ALLOW", attrs...)
	default:
		e.log.Debug("pass", attrs...)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func ruleLabel(r *config.Rule) string {
	if r == nil {
		return "default_action"
	}
	return "rule " + r.Name
}

func isLocal(ip netip.Addr) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
