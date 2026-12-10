package main

import (
	"context"
	"net/netip"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/policy"
)

func TestRouteNotificationsIncludeBothVPNHalfDefaults(t *testing.T) {
	for _, tc := range []struct {
		dest, mask route.Addr
		want       routeChanges
	}{
		{&route.Inet4Addr{}, &route.Inet4Addr{}, routeIPv4},
		{&route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{128}}, routeIPv4},
		{&route.Inet4Addr{IP: [4]byte{128}}, &route.Inet4Addr{IP: [4]byte{128}}, routeIPv4},
		{&route.Inet4Addr{IP: [4]byte{192, 0, 2}}, &route.Inet4Addr{IP: [4]byte{255, 255, 255}}, 0},
		{&route.Inet6Addr{}, &route.Inet6Addr{}, routeIPv6},
		{&route.Inet6Addr{}, &route.Inet6Addr{IP: [16]byte{128}}, routeIPv6},
		{&route.Inet6Addr{IP: [16]byte{128}}, &route.Inet6Addr{IP: [16]byte{128}}, routeIPv6},
		{&route.Inet6Addr{IP: [16]byte{0x20, 1}}, &route.Inet6Addr{IP: [16]byte{255, 255}}, 0},
	} {
		msg := &route.RouteMessage{Addrs: make([]route.Addr, unix.RTAX_MAX)}
		msg.Addrs[unix.RTAX_DST], msg.Addrs[unix.RTAX_NETMASK] = tc.dest, tc.mask
		for _, kind := range []int{unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE} {
			msg.Type = kind
			if got := defaultRouteChange(msg); got != tc.want {
				t.Errorf("type %d, destination %+v mask %+v: got %d, want %d", kind, tc.dest, tc.mask, got, tc.want)
			}
		}
		msg.Type = unix.RTM_GET
		if defaultRouteChange(msg) != 0 {
			t.Fatal("read-only lookups must not invalidate verification")
		}
	}
}

func TestRouteSecondHalfChangeRevokesFirewallAndIPv4Confirmation(t *testing.T) {
	cfg := &config.Config{Timezone: config.TimezoneConfig{
		Mode: "apply", Gate: true, ExitIP: "192.0.2.1", Zone: "Europe/Berlin",
	}}
	prober := egress.New(egress.Config{}, nil)
	a := app{prober: prober, engine: policy.New(cfg, prober, nil, nil, nil), defaultRouteChanged: make(chan struct{}, 1)}
	a.zoneGate = &zoneGate{
		power:  &a.powerState,
		lookup: func() routePath { return routePath{iface: "utun0", local: netip.MustParseAddr("198.51.100.1")} },
		read:   func() (string, error) { return cfg.Timezone.Zone, nil },
	}
	a.zoneGate.powerAvailable(nil)
	a.zoneGate.observe(cfg.Timezone, nil, a.zoneGate.snapshot(), netip.MustParseAddr(cfg.Timezone.ExitIP))
	calls := 0
	a.routeFirewall = func(context.Context) error { calls++; return nil }

	// The first half stays in place. Only the second half is replaced.
	msg := &route.RouteMessage{Type: unix.RTM_CHANGE, Addrs: make([]route.Addr, unix.RTAX_MAX)}
	msg.Addrs[unix.RTAX_DST] = &route.Inet6Addr{IP: [16]byte{128}}
	msg.Addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: [16]byte{128}}
	a.onRouteChanges(context.Background(), defaultRouteChange(msg))
	if reason := a.zoneGate.reason(cfg.Timezone); calls != 1 || reason != "" {
		t.Fatalf("IPv6 change: firewall revocations = %d, zone gate = %q", calls, reason)
	}

	msg.Addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: [4]byte{128}}
	msg.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{128}}
	a.onRouteChanges(context.Background(), defaultRouteChange(msg))
	if reason := a.zoneGate.reason(cfg.Timezone); calls != 2 || reason != waitingForVPN {
		t.Fatalf("IPv4 change: firewall revocations = %d, zone gate = %q", calls, reason)
	}
	select {
	case <-a.defaultRouteChanged:
	default:
		t.Fatal("IPv4 change did not request a fresh default route probe")
	}
}
