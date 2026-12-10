package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"netgate/internal/checkconn"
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
	a.routeFirewall = func(context.Context, string, int) error { calls++; return nil }

	// The first half stays in place. Only the second half is replaced.
	msg := &route.RouteMessage{Type: unix.RTM_CHANGE, Addrs: make([]route.Addr, unix.RTAX_MAX)}
	msg.Addrs[unix.RTAX_DST] = &route.Inet6Addr{IP: [16]byte{128}}
	msg.Addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: [16]byte{128}}
	a.onRouteChanges(context.Background(), defaultRouteChange(msg), nil)
	if reason := a.zoneGate.reason(cfg.Timezone); calls != 1 || reason != "" {
		t.Fatalf("IPv6 change: firewall revocations = %d, zone gate = %q", calls, reason)
	}

	msg.Addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: [4]byte{128}}
	msg.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: [4]byte{128}}
	a.onRouteChanges(context.Background(), defaultRouteChange(msg), nil)
	if reason := a.zoneGate.reason(cfg.Timezone); calls != 2 || reason != waitingForVPN {
		t.Fatalf("IPv4 change: firewall revocations = %d, zone gate = %q", calls, reason)
	}
	select {
	case <-a.defaultRouteChanged:
	default:
		t.Fatal("IPv4 change did not request a fresh default route probe")
	}
}

func TestRouteScopedDefaultRevokesOnlyItsInterface(t *testing.T) {
	scoped := func(dst, mask route.Addr) *route.RouteMessage {
		msg := &route.RouteMessage{Type: unix.RTM_CHANGE, Flags: unix.RTF_IFSCOPE, Addrs: make([]route.Addr, unix.RTAX_MAX)}
		msg.Addrs[unix.RTAX_DST], msg.Addrs[unix.RTAX_NETMASK] = dst, mask
		return msg
	}
	v6 := scoped(&route.Inet6Addr{}, &route.Inet6Addr{})
	if got := defaultRouteChange(v6); got != routeIPv6|routeScoped {
		t.Fatalf("scoped IPv6 default: got %d, want IPv6|scoped", got)
	}
	v4 := scoped(&route.Inet4Addr{}, &route.Inet4Addr{})
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("no lo0:", err)
	}

	for _, tc := range []struct {
		name, pathIface string
		msg             *route.RouteMessage
		family          int
		wantConfirmed   bool
	}{
		{"IPv6 on a secondary interface", "utun0", v6, 6, true},
		{"IPv4 on a secondary interface", "utun0", v4, 4, true},
		{"IPv4 on the verified path", "lo0", v4, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Timezone: config.TimezoneConfig{
				Mode: "apply", Gate: true, ExitIP: "192.0.2.1", Zone: "Europe/Berlin",
			}}
			prober := egress.New(egress.Config{}, nil)
			a := app{
				prober: prober, engine: policy.New(cfg, prober, nil, nil, nil),
				checks: &checkconn.Registry{}, defaultRouteChanged: make(chan struct{}, 1),
			}
			a.zoneGate = &zoneGate{
				power:  &a.powerState,
				lookup: func() routePath { return routePath{iface: tc.pathIface, local: netip.MustParseAddr("198.51.100.1")} },
				read:   func() (string, error) { return cfg.Timezone.Zone, nil },
			}
			a.zoneGate.powerAvailable(nil)
			a.zoneGate.observe(cfg.Timezone, nil, a.zoneGate.snapshot(), netip.MustParseAddr(cfg.Timezone.ExitIP))
			var gotIface string
			gotFamily, calls := -1, 0
			a.routeFirewall = func(_ context.Context, iface string, family int) error {
				calls++
				gotIface, gotFamily = iface, family
				return nil
			}

			// The kernel tags every notification from watchRoutes with the interface index.
			changes := defaultRouteChange(tc.msg)
			a.onRouteChanges(context.Background(), changes, lo)

			confirmed := a.zoneGate.reason(cfg.Timezone) == ""
			if confirmed != tc.wantConfirmed {
				t.Fatalf("zone confirmation kept = %v, want %v", confirmed, tc.wantConfirmed)
			}
			if calls != 1 {
				t.Fatalf("pf revocations = %d, want 1", calls)
			}
			if tc.wantConfirmed && (gotIface != "lo0" || gotFamily != tc.family) {
				t.Fatalf("pf revocation for %q/%d, want lo0/%d", gotIface, gotFamily, tc.family)
			}
			select {
			case <-a.defaultRouteChanged:
				if tc.wantConfirmed {
					t.Fatal("a secondary interface must not request a default route probe")
				}
			default:
				if !tc.wantConfirmed {
					t.Fatal("a change on the verified path must request a fresh probe")
				}
			}
		})
	}
}

func TestTimezoneWatcherLossRequiresResubscriptionAndFreshVerification(t *testing.T) {
	for _, watcher := range []string{"route", "zone"} {
		for _, gate := range []bool{true, false} {
			name := watcher + "/gate-on"
			if !gate {
				name = watcher + "/gate-off"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					cfg := &config.Config{Timezone: config.TimezoneConfig{
						Mode: "apply", Gate: gate, ExitIP: "192.0.2.1", Zone: "Europe/Berlin",
					}}
					prober := egress.New(egress.Config{}, nil)
					a := app{
						log: slog.New(slog.NewTextHandler(io.Discard, nil)), checks: &checkconn.Registry{},
						prober: prober, engine: policy.New(cfg, prober, nil, nil, nil), powerChanged: make(chan struct{}, 1),
					}
					a.zoneGate = &zoneGate{
						power: &a.powerState,
						lookup: func() routePath {
							return routePath{iface: "utun0", local: netip.MustParseAddr("198.51.100.1")}
						},
						read: func() (string, error) { return cfg.Timezone.Zone, nil },
					}
					a.zoneGate.powerAvailable(nil)
					confirm := func() {
						a.zoneGate.observe(cfg.Timezone, nil, a.zoneGate.snapshot(), netip.MustParseAddr(cfg.Timezone.ExitIP))
					}
					confirm()
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					leaseCtx, lease, err := a.checks.Begin(ctx, a.checks.Epoch(), io.NopCloser(nil))
					if err != nil {
						t.Fatal(err)
					}
					defer lease.Release()
					lost := map[string]*atomic.Bool{
						"route": &a.zoneGate.routeWatchLost,
						"zone":  &a.zoneGate.zoneWatchLost,
					}[watcher]
					revoked := 0
					a.routeFirewall = func(_ context.Context, iface string, family int) error {
						if iface != "" || family != 0 {
							t.Fatalf("watcher loss must invalidate every path, got %q/v%d", iface, family)
						}
						revoked++
						return nil
					}
					start := time.Now()
					attempts := 0
					a.watchTimezoneChanges(ctx, watcher, lost, func(ready func()) error {
						attempts++
						switch attempts {
						case 1:
							ready()
							return errors.New("watcher read failed")
						case 2:
							if !lost.Load() || (leaseCtx.Err() != nil) != gate {
								t.Fatalf("during outage: lost = %v, lease canceled = %v", lost.Load(), leaseCtx.Err() != nil)
							}
							if gate && (revoked != 1 || a.zoneGate.route.Load() != nil) {
								t.Fatal("watcher loss retained the old firewall verdicts or route confirmation")
							}
							confirm()
							if open := a.zoneGate.reason(cfg.Timezone) == ""; open == gate {
								t.Fatalf("gate open during outage = %t", open)
							}
							return errors.New("resubscription failed")
						case 3:
							if elapsed := time.Since(start); elapsed != 6*time.Second {
								t.Fatalf("retry backoff = %v, want 2s then 4s", elapsed)
							}
							ready()
							if lost.Load() {
								t.Fatal("watcher still marked unavailable after resubscription")
							}
							if gate && (revoked != 2 || a.zoneGate.reason(cfg.Timezone) != waitingForVPN || len(a.powerChanged) != 1) {
								t.Fatal("resubscription did not require fresh firewall and timezone checks")
							}
							confirm()
							if a.zoneGate.reason(cfg.Timezone) != "" {
								t.Fatal("gate still closed after fresh verification")
							}
							cancel()
							return ctx.Err()
						default:
							t.Fatal("unexpected subscription attempt")
							return nil
						}
					})
					if attempts != 3 || (!gate && (revoked != 0 || len(a.powerChanged) != 0)) {
						t.Fatalf("attempts = %d, revocations = %d, probes = %d", attempts, revoked, len(a.powerChanged))
					}
				})
			})
		}
	}
}
