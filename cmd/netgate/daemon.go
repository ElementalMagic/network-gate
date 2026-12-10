package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"netgate/internal/backend"
	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/power"
	"netgate/internal/procinfo"
	"netgate/internal/proxy"
	"netgate/internal/service"
	"netgate/internal/sysproxy"
	"netgate/internal/warmup"
	"netgate/internal/webui"
)

const version = "0.4.3"

func cmdRun(args []string) error {
	fs, cfgPath := newFlags("run")
	sysProxy := fs.Bool("system-proxy", false, "point macOS proxy settings at netgate while it runs")
	fs.Parse(args)

	if service.IsService() {
		return service.Run(func(ctx context.Context) error { return runDaemon(ctx, *cfgPath, *sysProxy) })
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runDaemon(ctx, *cfgPath, *sysProxy)
}

// runDaemon runs every enabled backend and the web UI until ctx is cancelled.
func runDaemon(ctx context.Context, cfgPath string, sysProxy bool) error {
	a, err := setup(cfgPath, true)
	if err != nil {
		return err
	}
	defer a.events.Close()
	a.setupZoneGate()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	px := &proxyBackend{srv: &proxy.Server{Addr: a.cfg.Listen, Decider: a.engine, Checks: a.checks, Logger: a.log}, ln: ln}
	backends := []backend.Backend{px}

	reloadFirewall := func() {}
	if a.cfg.Firewall.Enabled {
		fw, reload, err := newFirewall(a)
		if err != nil {
			a.log.Error("firewall backend unavailable; only the proxy enforces rules", "err", err)
		} else {
			backends = append(backends, fw...)
			reloadFirewall = reload
		}
	} else {
		a.log.Warn("firewall.enabled is false: only programs that use the proxy (or run in `netgate jail`) are checked")
	}
	statuses := func() []backend.Status {
		out := make([]backend.Status, 0, len(backends))
		for _, b := range backends {
			out = append(out, b.Status())
		}
		return out
	}

	a.powerChanged = make(chan struct{}, 1)
	a.routeConfigChanged = make(chan struct{}, 1)
	a.defaultRouteChanged = make(chan struct{}, 1)
	var wg sync.WaitGroup
	for _, b := range backends {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := b.Run(ctx); err != nil && ctx.Err() == nil {
				a.log.Error("backend stopped", "backend", b.Name(), "err", err)
			}
		}()
	}
	warmer := &warmup.Warmer{Config: a.engine.Config, DNS: a.engine.DNS(), Resolver: net.DefaultResolver, Logger: a.log}
	go warmer.Run(ctx)
	go a.prober.Run(ctx)
	go a.watchConfig(ctx, cfgPath, func() {
		a.prober.SetPrefer(proberPrefer(a.engine.Config()))
		reloadFirewall()
		warmer.Kick()
		select {
		case a.routeConfigChanged <- struct{}{}:
		default:
		}
	})
	a.engine.OnPauseChange(reloadFirewall)
	wg.Go(func() { a.watchSource(ctx) })
	wg.Go(func() { a.watchSystemZone(ctx) })
	wg.Go(func() { a.watchRouteChanges(ctx) })
	wg.Go(func() { a.watchDefaultRoute(ctx) })
	wg.Go(func() {
		power.Run(ctx, a.log, func(event power.Event) { a.onPower(ctx, event) }, func(err error) {
			if a.zoneGate == nil {
				return
			}
			a.zoneGate.powerAvailable(err)
			if !a.engine.Config().Timezone.GateEnabled() {
				return
			}
			if err != nil {
				a.checks.Revoke()
			}
			if a.zoneGateChanged != nil {
				a.zoneGateChanged()
			}
			a.kickRouteProbe()
		})
	})

	if a.cfg.UI.Listen != "off" {
		if err := a.startUI(ctx, statuses, &wg); err != nil {
			a.log.Error("web UI disabled", "err", err)
		}
	}

	names := make([]string, len(backends))
	for i, b := range backends {
		names[i] = b.Name()
	}
	a.log.Info("netgate running", "version", fullVersion(), "proxy", ln.Addr().String(), "backends", strings.Join(names, ","),
		"expected_countries", strings.Join(a.cfg.ExpectedCountries, ","), "rules", len(a.cfg.Rules),
		"event_log", a.cfg.Resolve(a.cfg.Log.File))

	restore := func() {}
	stateFile := a.cfg.Resolve("data/sysproxy-state.json")
	if sysProxy || a.cfg.SystemProxy {
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		port, _ := strconv.Atoi(portStr)
		if err := sysproxy.Enable(host, port, stateFile); err != nil {
			a.log.Error("system proxy not set", "err", err)
		} else {
			a.log.Info("system proxy settings now point at netgate; they are restored on exit")
			restore = func() {
				if err := sysproxy.Restore(stateFile); err != nil {
					a.log.Error("could not restore system proxy settings; run `netgate sysproxy-restore`", "err", err)
				} else {
					a.log.Info("system proxy settings restored")
				}
			}
		}
	}

	<-ctx.Done()
	a.log.Info("shutting down")
	// Restore the system proxy before the listener goes away so apps are not
	// left pointing at a dead port.
	restore()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		a.log.Warn("backends did not stop within 15s")
	}
	return nil
}

func (a *app) startUI(ctx context.Context, statuses func() []backend.Status, wg *sync.WaitGroup) error {
	tokenFile := a.cfg.Resolve("data/ui-token")
	srv, err := webui.New(webui.Deps{
		Engine: a.engine, Events: a.events, Prober: a.prober, Backends: statuses,
		Logger: a.log, TokenFile: tokenFile, Version: fullVersion(), Programs: procinfo.ListPrograms,
	})
	if err != nil {
		return err
	}
	shareWithAdmins(tokenFile)
	ln, err := net.Listen("tcp", a.cfg.UI.Listen)
	if err != nil {
		return err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ctx, ln); err != nil && ctx.Err() == nil {
			a.log.Error("web UI stopped", "err", err)
		}
	}()
	a.log.Info("web UI (open this link; `netgate ui` opens it too)", "url", srv.LoginURL(ln.Addr().String()))
	return nil
}

// proxyBackend adapts the proxy server to backend.Backend.
type proxyBackend struct {
	srv     *proxy.Server
	ln      net.Listener
	running atomic.Bool
	lastErr atomic.Value // string
}

func (p *proxyBackend) Name() string { return "proxy" }

func (p *proxyBackend) Run(ctx context.Context) error {
	p.running.Store(true)
	defer p.running.Store(false)
	err := p.srv.Serve(ctx, p.ln)
	if err != nil {
		p.lastErr.Store(err.Error())
	}
	return err
}

func (p *proxyBackend) Status() backend.Status {
	st := backend.Status{Name: "proxy", Active: p.running.Load(), Detail: map[string]any{"listen": p.ln.Addr().String()}}
	if e, ok := p.lastErr.Load().(string); ok {
		st.Error = e
	}
	if checks := p.srv.Checks; checks != nil {
		if reason := checks.Reason(); reason != "" {
			st.Detail["timezone_gate"] = reason
		}
	}
	return st
}

// watchConfig hot-reloads the config file when it changes.
func (a *app) watchConfig(ctx context.Context, path string, onReload func()) {
	modTime := func() time.Time {
		st, err := os.Stat(path)
		if err != nil {
			return time.Time{}
		}
		return st.ModTime()
	}
	last := modTime()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if m := modTime(); !m.Equal(last) {
			last = m
			cfg, err := config.Load(path)
			if err != nil {
				a.log.Error("config reload failed, keeping the previous config", "err", err)
				continue
			}
			a.engine.Update(cfg)
			onReload()
			a.log.Info("config reloaded (listen/ui/egress/geo.mmdb/log/firewall.enabled changes need a restart)", "rules", len(cfg.Rules))
		}
	}
}

// The IOKit callback acknowledges sleep immediately after this returns.
const powerCloseBudget = 2 * time.Second

func (a *app) onPower(ctx context.Context, event power.Event) {
	asleep := event == power.Sleep
	if a.engine.Config().Timezone.GateEnabled() {
		// Invalidate the previous confirmation before revoking sockets. A wake
		// becomes visible to the probe loop only after the pf close attempt.
		closing := power.Sleep
		a.powerState.Store(&closing)
		a.checks.Revoke()
		a.prober.Invalidate()
		if a.powerFirewall != nil {
			pfCtx, cancel := context.WithTimeout(ctx, powerCloseBudget)
			err := a.powerFirewall(pfCtx, asleep)
			cancel()
			if err != nil && ctx.Err() == nil {
				a.log.Warn("power: could not confirm pf check rules are closed", "err", err)
			}
		}
	} else if asleep {
		a.powerState.Store(&event)
		return
	} else {
		a.prober.Invalidate()
	}
	a.powerState.Store(&event)
	if !asleep {
		a.log.Info("power: wake detected", "dark", event == power.DarkWake)
	}
	a.kickRouteProbe()
}

func (a *app) refreshFirewallRoute(ctx context.Context, iface string, family int) {
	if a.routeFirewall == nil {
		return
	}
	closeCtx, cancel := context.WithTimeout(ctx, powerCloseBudget)
	defer cancel()
	if err := a.routeFirewall(closeCtx, iface, family); err != nil && ctx.Err() == nil {
		a.log.Warn("timezone: could not confirm pf closure after route change", "err", err)
	}
}

func (a *app) kickRouteProbe() {
	select {
	case a.powerChanged <- struct{}{}:
	default:
	}
}

const routeProbeInterval = 15 * time.Second

func (a *app) watchSource(ctx context.Context) {
	var lastSrc string
	for {
		if src, err := a.prober.Source(ctx); err != nil {
			if lastSrc != "error" && ctx.Err() == nil {
				a.log.Warn("source (real location) unknown", "err", err)
			}
			lastSrc = "error"
		} else if k := src.Interface + src.Country + src.PublicIP.String(); k != lastSrc {
			a.log.Info("source (real location)", "country", orUnknown(src.Country), "ip", src.PublicIP, "iface", src.Interface)
			lastSrc = k
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(routeProbeInterval):
		}
	}
}

// watchDefaultRoute logs changes to the main route and updates the system
// timezone. A power transition cancels old work, even if a probe is blocked.
func (a *app) watchDefaultRoute(ctx context.Context) {
	z := newZoneController()
	defer z.observe(a, config.TimezoneConfig{}, "")
	timer := time.NewTimer(0)
	defer timer.Stop()
	routeTick := time.NewTicker(2 * time.Second)
	defer routeTick.Stop()
	type result struct {
		info egress.Info
		err  error
	}
	var done <-chan result
	var cancelProbe context.CancelFunc = func() {}
	defer func() { cancelProbe() }()
	var probingPower *power.Event
	var probeConfig config.TimezoneConfig
	var probePath, lastPath *routePath
	var checkingConfig = a.engine.Config().Timezone
	var fastRetry bool
	invalidate := func() {
		cancelProbe()
		done = nil
	}
	var recovering bool
	var lastGateReason string
	gateActive := false
	updateGate := func(cfg config.TimezoneConfig) string {
		reason := a.engine.TimezoneGateReason(cfg)
		active := a.zoneGate != nil && cfg.GateEnabled()
		if reason != lastGateReason || active != gateActive {
			if active && reason != "" {
				a.checks.Revoke()
			}
			if a.zoneGateChanged != nil {
				a.zoneGateChanged()
			}
			if active {
				if reason == "" {
					a.log.Info("timezone gate: VPN exit and system zone confirmed", "zone", cfg.Zone)
				} else {
					a.log.Info("timezone gate: "+reason, "zone", cfg.Zone)
				}
			}
			lastGateReason, gateActive = reason, active
		}
		return reason
	}
	guardZone := func(cfg config.TimezoneConfig, work func()) {
		if a.zoneGate == nil || !cfg.GateEnabled() {
			work()
			return
		}
		closePF := func(ctx context.Context) error {
			updateGate(cfg)
			if a.closeZoneFirewall != nil {
				return a.closeZoneFirewall(ctx)
			}
			return nil
		}
		deadline, cancel := context.WithTimeout(ctx, powerCloseBudget)
		defer cancel()
		if err := a.zoneGate.holdForZoneChange(deadline, cfg, closePF, work); err != nil && ctx.Err() == nil {
			a.log.Warn("timezone: waiting for pf to confirm the gate is closed", "err", err)
		}
		updateGate(cfg)
	}
	updateGate(checkingConfig)
	observe := func(cfg config.TimezoneConfig, ip string) {
		if a.zoneGate != nil && cfg.GateEnabled() && ip != "" {
			if addr, err := netip.ParseAddr(ip); err == nil && !cfg.MatchesExit(addr) {
				a.zoneGate.repairing.Store(true)
			}
		}
		guardZone(cfg, func() { z.observe(a, cfg, ip) })
	}
	refreshPath := func(reverifyPF bool) {
		cfg := a.engine.Config().Timezone
		if a.zoneGate == nil || (cfg.Mode != "apply" && cfg.Mode != "preview") {
			return
		}
		if path := a.zoneGate.snapshot(); path != lastPath {
			lastPath = path
			a.prober.Invalidate()
			invalidate()
			updateGate(cfg)
			if reverifyPF && cfg.GateEnabled() {
				a.refreshFirewallRoute(ctx, "", 0)
			}
			timer.Reset(0)
		}
	}
	var lastVis string
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.systemZoneChanged:
			cfg := a.engine.Config().Timezone
			if cfg.GateEnabled() {
				guardZone(cfg, func() { z.repair(a, cfg) })
				if a.zoneGate.repairing.Load() {
					timer.Reset(3 * time.Second)
				}
			}
		case <-routeTick.C:
			refreshPath(true)
		case <-a.defaultRouteChanged:
			refreshPath(false)
		case <-a.routeConfigChanged:
			cfg := a.engine.Config().Timezone
			if checkingConfig == cfg {
				continue
			}
			checkingConfig = cfg
			if cfg.GateEnabled() {
				a.checks.Revoke()
			} else if a.zoneGate != nil {
				a.zoneGate.repairing.Store(false)
			}
			updateGate(cfg)
			invalidate()
			observe(cfg, "")
			timer.Reset(0)
		case <-a.powerChanged:
			cfg := a.engine.Config().Timezone
			updateGate(cfg)
			invalidate()
			event := a.powerState.Load()
			if event != nil && *event == power.Sleep {
				timer.Stop()
				continue
			}
			recovering = true
			fastRetry = cfg.GateEnabled() && a.zoneGate != nil
			observe(cfg, "")
			timer.Reset(0)
		case <-timer.C:
			invalidate()
			probingPower = a.powerState.Load()
			if probingPower != nil && *probingPower == power.Sleep {
				continue
			}
			probeConfig = a.engine.Config().Timezone
			probeCtx, cancel := context.WithCancel(ctx)
			cancelProbe = cancel
			probePath = nil
			if a.zoneGate != nil && (probeConfig.Mode == "apply" || probeConfig.Mode == "preview") {
				probePath = a.zoneGate.snapshot()
				if lastPath != nil && probePath != lastPath && probeConfig.GateEnabled() {
					a.prober.Invalidate()
					updateGate(probeConfig)
					a.refreshFirewallRoute(ctx, "", 0)
				}
				lastPath = probePath
			}
			if a.zoneGate != nil && (recovering || probePath != nil) {
				probeCtx = egress.WithFreshProbes(probeCtx)
			}
			out := make(chan result, 1)
			done = out
			go func() {
				info, err := a.prober.Visible(probeCtx, defaultRouteProbes[0])
				out <- result{info, err}
			}()
		case r := <-done:
			cancelProbe()
			done = nil
			if ctx.Err() != nil || probingPower != a.powerState.Load() {
				continue
			}
			cfg := a.engine.Config().Timezone
			if cfg != probeConfig {
				updateGate(cfg)
				timer.Reset(0)
				continue
			}
			ip := netip.Addr{}
			vis, err := r.info, r.err
			if err == nil {
				ip = vis.PublicIP
			}
			if probePath != nil {
				current := a.zoneGate.snapshot()
				if current != probePath || (err == nil && !routeExit(probePath, current, vis).IsValid()) {
					a.prober.Invalidate()
					updateGate(cfg)
					timer.Reset(0)
					continue
				}
			}
			if a.zoneGate != nil {
				a.zoneGate.observe(cfg, probingPower, probePath, ip)
				updateGate(cfg)
			}
			observation := ""
			if ip.IsValid() {
				observation = ip.String()
			}
			observe(cfg, observation)
			reason := updateGate(cfg)
			if err != nil {
				if lastVis != "error" {
					a.log.Warn("visible country via default route unknown", "err", err)
				}
				lastVis = "error"
			} else if k := vis.Interface + vis.Country + vis.PublicIP.String(); k != lastVis {
				a.log.Info("visible to servers via default route", "country", orUnknown(vis.Country), "ip", vis.PublicIP, "iface", vis.Interface)
				lastVis = k
			}
			delay := routeProbeInterval
			if (fastRetry && reason == waitingForVPN) || reason == waitingForZone {
				delay = 3 * time.Second
			} else {
				recovering, fastRetry = false, false
			}
			timer.Reset(delay)
		}
	}
}

var errNoFirewall = errors.New("system-wide interception is implemented for macOS (pf) and Windows (WinDivert) only")
