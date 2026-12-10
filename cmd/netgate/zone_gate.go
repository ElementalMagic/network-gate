package main

import (
	"net/netip"
	"sync/atomic"

	"netgate/internal/config"
	"netgate/internal/power"
)

const (
	waitingForVPN  = "waiting for a verified VPN exit"
	waitingForZone = "waiting for the configured macOS timezone"
)

type verifiedRoute struct {
	config config.TimezoneConfig
	power  *power.Event
}

type zoneGate struct {
	read  func() (string, error)
	power *atomic.Pointer[power.Event]
	route atomic.Pointer[verifiedRoute]
}

func (g *zoneGate) observe(cfg config.TimezoneConfig, epoch *power.Event, ip netip.Addr) {
	if cfg.GateEnabled() && cfg.MatchesExit(ip) {
		g.route.Store(&verifiedRoute{cfg, epoch})
	} else {
		g.route.Store(nil)
	}
}

func (g *zoneGate) reason(cfg config.TimezoneConfig) string {
	if !cfg.GateEnabled() {
		return ""
	}
	route := g.route.Load()
	if route == nil || route.config != cfg || route.power != g.power.Load() {
		return waitingForVPN
	}
	if zone, err := g.read(); err != nil || zone != cfg.Zone {
		return waitingForZone
	}
	return ""
}
