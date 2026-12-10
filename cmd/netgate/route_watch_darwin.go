package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func (a *app) watchRouteChanges(ctx context.Context) {
	err := watchRoutes(ctx, func(changes routeChanges) { a.onRouteChanges(ctx, changes) })
	if err != nil && ctx.Err() == nil {
		a.log.Warn("timezone: cannot watch route notifications; using route snapshots", "err", err)
	}
}

func (a *app) onRouteChanges(ctx context.Context, changes routeChanges) {
	cfg := a.engine.Config().Timezone
	ipv4Changed := changes&routeIPv4 != 0 && (cfg.Mode == "apply" || cfg.Mode == "preview")
	if !ipv4Changed && !cfg.GateEnabled() {
		return
	}
	if ipv4Changed {
		a.zoneGate.invalidatePath()
	}
	a.prober.Invalidate()
	if cfg.GateEnabled() {
		a.checks.Revoke()
		a.refreshFirewallRoute(ctx)
	}
	if ipv4Changed {
		select {
		case a.defaultRouteChanged <- struct{}{}:
		default:
		}
	}
}

// Use routing notifications to catch a route that changes and changes back
// between lookups, including a next-hop change with the same interface.
func watchRoutes(ctx context.Context, changed func(routeChanges)) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	f := os.NewFile(uintptr(fd), "route socket")
	defer f.Close()
	if err := f.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("route socket cannot be interrupted: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { f.Close() })
	defer stop()

	buf := make([]byte, 8192)
	for ctx.Err() == nil {
		n, err := f.Read(buf)
		if err != nil {
			return err
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		if err != nil {
			continue
		}
		var changes routeChanges
		for _, message := range messages {
			if rt, ok := message.(*route.RouteMessage); ok {
				changes |= defaultRouteChange(rt)
			}
		}
		if changes != 0 {
			changed(changes)
		}
	}
	return nil
}

type routeChanges uint8

const (
	routeIPv4 routeChanges = 1 << iota
	routeIPv6
)

func defaultRouteChange(rt *route.RouteMessage) routeChanges {
	switch rt.Type {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
	default:
		return 0
	}
	if rt.Err != nil || rt.Flags&unix.RTF_WASCLONED != 0 || len(rt.Addrs) <= unix.RTAX_DST {
		return 0
	}
	var mask route.Addr
	if len(rt.Addrs) > unix.RTAX_NETMASK {
		mask = rt.Addrs[unix.RTAX_NETMASK]
	}
	switch addr := rt.Addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		if m, ok := mask.(*route.Inet4Addr); ok {
			if m.IP == [4]byte{} || m.IP == [4]byte{128} {
				return routeIPv4
			}
			// Keep watching more specific routes to the IPv4 probe.
			ip := defaultRouteProbes[0].As4()
			for i, bits := range m.IP {
				if ip[i]&bits != addr.IP[i]&bits {
					return 0
				}
			}
			return routeIPv4
		}
		ip := netip.AddrFrom4(addr.IP)
		if ip == defaultRouteProbes[0] || (ip.IsUnspecified() && rt.Flags&unix.RTF_HOST == 0) {
			return routeIPv4
		}
	case *route.Inet6Addr:
		if m, ok := mask.(*route.Inet6Addr); ok {
			if m.IP == [16]byte{} || m.IP == [16]byte{128} {
				return routeIPv6
			}
		} else if addr.IP == [16]byte{} && rt.Flags&unix.RTF_HOST == 0 {
			return routeIPv6
		}
	}
	return 0
}
