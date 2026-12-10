package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func (a *app) watchRouteChanges(ctx context.Context) {
	a.watchTimezoneChanges(ctx, "route", &a.zoneGate.routeWatchLost, func(ready func()) error {
		return watchRoutes(ctx, ready, func(index int, changes routeChanges) {
			iface, _ := net.InterfaceByIndex(index)
			a.onRouteChanges(ctx, changes, iface)
		})
	})
}

func (a *app) onRouteChanges(ctx context.Context, changes routeChanges, iface *net.Interface) {
	if changes&^routeScoped == 0 {
		return
	}
	cfg := a.engine.Config().Timezone
	if changes&routeScoped != 0 {
		changes &^= routeScoped
		// An interface-scoped default only steers sockets bound to that
		// interface (netgate's own probes among them). It moves the shared
		// IPv4 path only when that interface carries it; otherwise revoke
		// just that interface's verdicts and sockets.
		if iface != nil && !(changes&routeIPv4 != 0 && a.zoneGate != nil && a.zoneGate.pathIface() == iface.Name) {
			if cfg.GateEnabled() {
				a.revokeInterface(ctx, changes, iface)
			}
			return
		}
	}
	ipv4Changed := changes&routeIPv4 != 0 && (cfg.Mode == "apply" || cfg.Mode == "preview")
	if !ipv4Changed && !cfg.GateEnabled() {
		return
	}
	if ipv4Changed {
		a.zoneGate.invalidatePath()
	}
	a.prober.Invalidate()
	if cfg.GateEnabled() {
		var name string
		if iface != nil {
			name = iface.Name
		}
		family := 0
		switch changes {
		case routeIPv4:
			family = 4
		case routeIPv6:
			family = 6
		}
		if ipv4Changed {
			// A new IPv4 path invalidates the shared timezone confirmation.
			a.checks.Revoke()
		} else {
			locals := interfaceIPv6Addresses(iface)
			a.checks.RevokePath(func(ip netip.Addr) bool {
				return !ip.IsValid() || ip.Is6() && (len(locals) == 0 || slices.Contains(locals, ip))
			})
		}
		a.refreshFirewallRoute(ctx, name, family)
	}
	if ipv4Changed {
		select {
		case a.defaultRouteChanged <- struct{}{}:
		default:
		}
	}
}

func (a *app) revokeInterface(ctx context.Context, changes routeChanges, iface *net.Interface) {
	locals := interfaceAddresses(iface, changes)
	if len(locals) > 0 {
		a.checks.RevokePath(func(ip netip.Addr) bool { return slices.Contains(locals, ip) })
	}
	family := 0
	switch changes {
	case routeIPv4:
		family = 4
	case routeIPv6:
		family = 6
	}
	a.refreshFirewallRoute(ctx, iface.Name, family)
}

// interfaceAddresses lists the interface's local addresses of the changed families.
func interfaceAddresses(iface *net.Interface, changes routeChanges) []netip.Addr {
	addrs, _ := iface.Addrs()
	var ips []netip.Addr
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.Is4() && changes&routeIPv4 != 0 || ip.Is6() && changes&routeIPv6 != 0 {
			ips = append(ips, ip)
		}
	}
	return ips
}

func interfaceIPv6Addresses(iface *net.Interface) []netip.Addr {
	if iface == nil {
		return nil
	}
	addrs, _ := iface.Addrs()
	var ips []netip.Addr
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipNet.IP); ok && ip.Is6() && !ip.Is4In6() {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

// Use routing notifications to catch a route that changes and changes back
// between lookups, including a next-hop change with the same interface.
func watchRoutes(ctx context.Context, ready func(), changed func(int, routeChanges)) error {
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

	ready()
	buf := make([]byte, 8192)
	for ctx.Err() == nil {
		n, err := f.Read(buf)
		if err != nil {
			return err
		}
		messages, err := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		if err != nil {
			return err
		}
		byInterface := map[int]routeChanges{}
		unscoped := map[int]bool{}
		for _, message := range messages {
			if rt, ok := message.(*route.RouteMessage); ok {
				if changes := defaultRouteChange(rt); changes != 0 {
					byInterface[rt.Index] |= changes &^ routeScoped
					unscoped[rt.Index] = unscoped[rt.Index] || changes&routeScoped == 0
				}
			}
		}
		for index, changes := range byInterface {
			if !unscoped[index] {
				changes |= routeScoped
			}
			changed(index, changes)
		}
	}
	return nil
}

type routeChanges uint8

const (
	routeIPv4 routeChanges = 1 << iota
	routeIPv6
	// routeScoped marks changes that come only from interface-scoped routes.
	routeScoped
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
	changes := routeChangeFor(rt)
	if changes != 0 && rt.Flags&unix.RTF_IFSCOPE != 0 {
		changes |= routeScoped
	}
	return changes
}

func routeChangeFor(rt *route.RouteMessage) routeChanges {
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
