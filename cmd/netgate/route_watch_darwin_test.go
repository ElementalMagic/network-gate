package main

import (
	"net/netip"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestRouteNotificationsIncludeVPNHalfDefault(t *testing.T) {
	dst := defaultRouteProbes[0]
	msg := &route.RouteMessage{Type: unix.RTM_CHANGE, Addrs: make([]route.Addr, unix.RTAX_MAX)}
	msg.Addrs[unix.RTAX_DST] = &route.Inet4Addr{}
	msg.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{128}}
	if !affectsIPv4Route(msg, dst) {
		t.Fatal("IPv4 route did not match a VPN half-default")
	}
	if affectsIPv4Route(msg, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("route event affected an address outside its prefix")
	}
	msg.Type = unix.RTM_GET
	if affectsIPv4Route(msg, dst) {
		t.Fatal("read-only lookups must not invalidate verification")
	}
}
