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
	err := watchIPv4Route(ctx, defaultRouteProbes[0], func() {
		cfg := a.engine.Config().Timezone
		if cfg.Mode != "apply" && cfg.Mode != "preview" {
			return
		}
		a.zoneGate.invalidatePath()
		a.prober.Invalidate()
		if cfg.GateEnabled() {
			a.checks.Revoke()
			a.refreshFirewallRoute(ctx)
		}
		select {
		case a.defaultRouteChanged <- struct{}{}:
		default:
		}
	})
	if err != nil && ctx.Err() == nil {
		a.log.Warn("timezone: cannot watch route notifications; using route snapshots", "err", err)
	}
}

// Use routing notifications to catch a route that changes and changes back
// between lookups, including a next-hop change with the same interface.
func watchIPv4Route(ctx context.Context, dst netip.Addr, changed func()) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_INET)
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
		for _, message := range messages {
			if rt, ok := message.(*route.RouteMessage); ok && affectsIPv4Route(rt, dst) {
				changed()
				break
			}
		}
	}
	return nil
}

func affectsIPv4Route(rt *route.RouteMessage, dst netip.Addr) bool {
	switch rt.Type {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
	default:
		return false
	}
	if rt.Err != nil || rt.Flags&unix.RTF_WASCLONED != 0 || len(rt.Addrs) <= unix.RTAX_DST {
		return false
	}
	addr, ok := rt.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
	if !ok {
		return false
	}
	network := netip.AddrFrom4(addr.IP)
	if len(rt.Addrs) > unix.RTAX_NETMASK {
		if mask, ok := rt.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok {
			ip := dst.As4()
			for i, m := range mask.IP {
				if ip[i]&m != addr.IP[i]&m {
					return false
				}
			}
			return true
		}
	}
	return network.IsUnspecified() || network == dst
}
