package main

import (
	"context"
	"io"
	"log/slog"
	"slices"
	"testing"

	"netgate/internal/checkconn"
	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/policy"
	"netgate/internal/power"
)

func TestPowerUsesReloadedGateConfig(t *testing.T) {
	ctx := context.Background()
	prober := egress.New(egress.Config{}, nil)
	initial := &config.Config{Timezone: config.TimezoneConfig{Mode: "apply"}}
	a := app{
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		prober:       prober,
		engine:       policy.New(initial, prober, nil, nil, nil),
		checks:       &checkconn.Registry{},
		powerChanged: make(chan struct{}, 1),
	}
	var pfCalls []bool
	a.powerFirewall = func(_ context.Context, asleep bool) error {
		pfCalls = append(pfCalls, asleep)
		return nil
	}
	transition := func(event power.Event, revoked, probe bool, wantPF ...bool) {
		t.Helper()
		pfCalls = nil
		leaseCtx, lease, err := a.checks.Begin(ctx, a.checks.Epoch(), io.NopCloser(nil))
		if err != nil {
			t.Fatal(err)
		}
		defer lease.Release()
		a.onPower(ctx, event)
		if (leaseCtx.Err() != nil) != revoked || !slices.Equal(pfCalls, wantPF) {
			t.Fatalf("event %v: lease revoked = %t, firewall calls = %v; want %t, %v",
				event, leaseCtx.Err() != nil, pfCalls, revoked, wantPF)
		}
		if requested := len(a.powerChanged) != 0; requested != probe {
			t.Fatalf("event %v: probe requested = %t, want %t", event, requested, probe)
		}
		if probe {
			<-a.powerChanged
		}
	}

	transition(power.Sleep, false, false)
	transition(power.DarkWake, false, true)
	a.engine.Update(&config.Config{Timezone: config.TimezoneConfig{Mode: "apply", Gate: true}})
	transition(power.Sleep, true, true, true)
	transition(power.DarkWake, true, true, false)
	transition(power.Sleep, true, true, true)
	a.engine.Update(&config.Config{Timezone: config.TimezoneConfig{Mode: "off", Gate: true}})
	transition(power.FullWake, false, true)
	transition(power.Sleep, false, false)
}
