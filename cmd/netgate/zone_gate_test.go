package main

import (
	"context"
	"errors"

	"net/netip"
	"netgate/internal/egress"
	"sync/atomic"
	"testing"

	"netgate/internal/config"
	"netgate/internal/power"
)

func TestZoneGateRequiresReadBackAndVerifiedExit(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.1, 192.0.2.2", Zone: "Europe/Berlin"}
	var epoch atomic.Pointer[power.Event]
	currentZone := "Europe/Moscow"
	var readErr error
	g := zoneGate{power: &epoch, read: func() (string, error) { return currentZone, readErr },
		lookup: func() routePath { return routePath{iface: "utun16"} }}
	g.powerAvailable(nil)
	path := g.snapshot()
	check := func(want string) {
		t.Helper()
		if got := g.reason(cfg); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	exit := netip.MustParseAddr("192.0.2.2")
	check(waitingForVPN)
	g.observe(cfg, nil, path, netip.MustParseAddr("198.51.100.1"))
	check(waitingForVPN)
	g.observe(cfg, nil, path, exit)
	check(waitingForZone)
	currentZone = cfg.Zone
	readErr = errors.New("read failed")
	check(waitingForZone)
	readErr = nil
	check("")
	currentZone = "Europe/Moscow"
	check(waitingForZone)
	currentZone = cfg.Zone
	wake := power.DarkWake
	epoch.Store(&wake)
	check(waitingForVPN)
	g.observe(cfg, nil, path, exit) // an answer from before wake must not reopen the gate
	check(waitingForVPN)
	g.observe(cfg, &wake, path, exit)
	check("")
	g.observe(cfg, &wake, path, netip.Addr{})
	check(waitingForVPN)
	cfg.Mode = "preview"
	check("")
}

func TestZoneGateClosesWithoutPowerRegistration(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.1", Zone: "Europe/Berlin"}
	var epoch atomic.Pointer[power.Event]
	g := zoneGate{power: &epoch, read: func() (string, error) { return cfg.Zone, nil },
		lookup: func() routePath { return routePath{iface: "utun16"} }}
	g.observe(cfg, nil, g.snapshot(), netip.MustParseAddr(cfg.ExitIP))
	if got := g.reason(cfg); got != waitingForPower {
		t.Fatalf("before registration: %q", got)
	}
	g.powerAvailable(nil)
	if got := g.reason(cfg); got != "" {
		t.Fatalf("after registration: %q", got)
	}
	g.powerAvailable(errors.New("registration failed"))
	if got := g.reason(cfg); got != "macOS sleep notifications unavailable: registration failed" {
		t.Fatalf("without IOKit: %q", got)
	}
	cfg.Gate = false
	if got := g.reason(cfg); got != "" {
		t.Fatalf("gate off: %q", got)
	}
}

func TestZoneGateDiscardsProbeOnDefaultRouteChange(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.1", Zone: "Europe/Berlin"}
	var epoch atomic.Pointer[power.Event]
	local := netip.MustParseAddr("198.51.100.1")
	current := routePath{iface: "utun16", local: local}
	g := zoneGate{power: &epoch, read: func() (string, error) { return cfg.Zone, nil },
		lookup: func() routePath { return current }}
	g.powerAvailable(nil)
	old := g.snapshot()
	info := egress.Info{Interface: old.iface, LocalIP: local, PublicIP: netip.MustParseAddr(cfg.ExitIP)}
	g.observe(cfg, nil, old, routeExit(old, g.snapshot(), info))
	if got := g.reason(cfg); got != "" {
		t.Fatalf("original route: %q", got)
	}
	current.iface = "en0"
	if got := g.reason(cfg); got != waitingForVPN {
		t.Fatalf("new route inherited verification: %q", got)
	}
	current.iface = old.iface
	reverted := g.snapshot()
	g.observe(cfg, nil, reverted, routeExit(old, reverted, info))
	if got := g.reason(cfg); got != waitingForVPN {
		t.Fatalf("accepted answer from before the route changed: %q", got)
	}
	g.observe(cfg, nil, reverted, routeExit(reverted, reverted, info))
	if got := g.reason(cfg); got != "" {
		t.Fatalf("fresh answer on restored route: %q", got)
	}
	g.invalidatePath() // a routing notification with unchanged interface and source
	if got := g.reason(cfg); got != waitingForVPN {
		t.Fatalf("next-hop change retained the old verification: %q", got)
	}
}

func TestTimezoneRepairWaitsForPFAndReadBack(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "apply", Gate: true, ExitIP: "192.0.2.1", Zone: "Europe/Berlin"}
	var epoch atomic.Pointer[power.Event]
	zone := "Europe/Moscow"
	g := zoneGate{power: &epoch, read: func() (string, error) { return zone, nil },
		lookup: func() routePath { return routePath{iface: "utun16"} }}
	g.powerAvailable(nil)
	g.observe(cfg, nil, g.snapshot(), netip.MustParseAddr(cfg.ExitIP))
	var writes int
	repair := func() { writes++; zone = cfg.Zone }
	pfFailure := errors.New("pf load failed")
	closePF := func(context.Context) error {
		if got := g.reason(cfg); got != waitingForZone {
			t.Fatalf("gate must already be held closed: %q", got)
		}
		return pfFailure
	}
	if err := g.holdForZoneChange(context.Background(), cfg, closePF, repair); err != pfFailure || writes != 0 {
		t.Fatalf("failed PF load: writes %d, err %v", writes, err)
	}
	zone = cfg.Zone
	if got := g.reason(cfg); got != waitingForZone {
		t.Fatalf("read-back reopened without PF confirmation: %q", got)
	}
	pfFailure = nil
	if err := g.holdForZoneChange(context.Background(), cfg, closePF, func() { zone = "Europe/Moscow" }); err != nil {
		t.Fatal(err)
	}
	if got := g.reason(cfg); got != waitingForZone {
		t.Fatalf("repair reopened despite wrong read-back: %q", got)
	}
	if err := g.holdForZoneChange(context.Background(), cfg, closePF, repair); err != nil || writes != 1 || g.reason(cfg) != "" {
		t.Fatalf("repair after PF confirmation: writes %d, err %v, gate %q", writes, err, g.reason(cfg))
	}
}
