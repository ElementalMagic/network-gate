package main

import (
	"errors"
	"net/netip"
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
	g := zoneGate{power: &epoch, read: func() (string, error) { return currentZone, readErr }}
	check := func(want string) {
		t.Helper()
		if got := g.reason(cfg); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	exit := netip.MustParseAddr("192.0.2.2")
	check(waitingForVPN)
	g.observe(cfg, nil, netip.MustParseAddr("198.51.100.1"))
	check(waitingForVPN)
	g.observe(cfg, nil, exit)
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
	g.observe(cfg, nil, exit) // an answer from before wake must not reopen the gate
	check(waitingForVPN)
	g.observe(cfg, &wake, exit)
	check("")
	g.observe(cfg, &wake, netip.Addr{})
	check(waitingForVPN)
	cfg.Mode = "preview"
	check("")
}
