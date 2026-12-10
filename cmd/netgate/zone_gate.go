package main

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"

	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/power"
)

const (
	waitingForVPN   = "waiting for a verified VPN exit"
	waitingForZone  = "waiting for the configured macOS timezone"
	waitingForPower = "waiting for macOS sleep notifications"
)

type routePath struct {
	iface string
	local netip.Addr
}

type verifiedRoute struct {
	config config.TimezoneConfig
	power  *power.Event
	path   *routePath
}

type zoneGate struct {
	read        func() (string, error)
	lookup      func() routePath
	power       *atomic.Pointer[power.Event]
	powerStatus atomic.Pointer[string]
	repairing   atomic.Bool
	route       atomic.Pointer[verifiedRoute]

	routeWatchLost atomic.Bool
	zoneWatchLost  atomic.Bool

	mu   sync.Mutex
	path *routePath
}

func (g *zoneGate) powerAvailable(err error) {
	reason := ""
	if err != nil {
		reason = fmt.Sprintf("macOS sleep notifications unavailable: %v", err)
	}
	g.powerStatus.Store(&reason)
}

func (g *zoneGate) snapshot() *routePath {
	g.mu.Lock()
	defer g.mu.Unlock()
	current := g.lookup()
	if g.path == nil || *g.path != current {
		g.path = &current
		g.route.Store(nil)
	}
	return g.path
}

// pathIface names the interface of the last observed IPv4 probe path.
func (g *zoneGate) pathIface() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.path == nil {
		return ""
	}
	return g.path.iface
}

func (g *zoneGate) invalidatePath() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.path = nil
	g.route.Store(nil)
}

func routeExit(path, current *routePath, info egress.Info) netip.Addr {
	if path == nil || path != current || path.iface == "" || info.Interface != path.iface || info.LocalIP != path.local {
		return netip.Addr{}
	}
	return info.PublicIP
}

func (g *zoneGate) observe(cfg config.TimezoneConfig, epoch *power.Event, path *routePath, ip netip.Addr) {
	if cfg.GateEnabled() && cfg.MatchesExit(ip) {
		g.route.Store(&verifiedRoute{cfg, epoch, path})
	} else {
		g.route.Store(nil)
	}
}

func (g *zoneGate) reason(cfg config.TimezoneConfig) string {
	if !cfg.GateEnabled() {
		return ""
	}
	status := g.powerStatus.Load()
	if status == nil {
		return waitingForPower
	}
	if *status != "" {
		return *status
	}
	if g.routeWatchLost.Load() {
		return "waiting for macOS route notifications"
	}
	if g.zoneWatchLost.Load() {
		return "waiting for macOS timezone notifications"
	}
	epoch := g.power.Load()
	if epoch != nil && *epoch == power.Sleep {
		return waitingForVPN
	}
	path := g.snapshot()
	route := g.route.Load()
	if route == nil || route.config != cfg || route.power != epoch || route.path != path {
		return waitingForVPN
	}
	if zone, err := g.read(); g.repairing.Load() || err != nil || zone != cfg.Zone {
		return waitingForZone
	}
	return ""
}

// holdForZoneChange keeps both enforcement paths closed even if macOS briefly
// reports the target zone again while the firewall or controller is busy.
func (g *zoneGate) holdForZoneChange(ctx context.Context, cfg config.TimezoneConfig, closePF func(context.Context) error, repair func()) error {
	zone, err := g.read()
	if !cfg.GateEnabled() || (!g.repairing.Load() && err == nil && zone == cfg.Zone) {
		repair()
		return nil
	}
	g.repairing.Store(true)
	if closePF != nil {
		if err := closePF(ctx); err != nil {
			return err
		}
	}
	repair()
	zone, err = g.read()
	if (err == nil && zone == cfg.Zone) || g.route.Load() == nil {
		g.repairing.Store(false)
	}
	return nil
}
