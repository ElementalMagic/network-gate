package config

import (
	"bytes"
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func TestTimezoneGateChecksProbeProviderCoverage(t *testing.T) {
	for _, tc := range []struct {
		name      string
		providers []string
		rules     []Rule
		gate      bool
		wantError bool
		wantLog   bool
	}{
		{
			name:      "all covered",
			providers: []string{"https://ip.example.test:8443/path", "http://192.0.2.42"},
			rules:     []Rule{{Match: []string{"*.example.test", "192.0.2.0/24"}}},
			gate:      true,
			wantError: true,
		},
		{
			name:      "some covered",
			providers: []string{"https://ip.example.test/path", "https://other.test"},
			rules:     []Rule{{Match: []string{"example.test"}}},
			gate:      true,
			wantLog:   true,
		},
		{
			name:    "defaults",
			rules:   []Rule{{Match: []string{"cloudflare.com"}}},
			gate:    true,
			wantLog: true,
		},
		{
			name:      "earlier allow and app-only rule",
			providers: []string{"https://ip.example.test"},
			rules: []Rule{
				{Apps: []string{"browser"}, Match: []string{"ip.example.test"}},
				{Action: ActionAllow, Match: []string{"ip.example.test"}},
				{Match: []string{"example.test"}},
			},
			gate: true,
		},
		{
			name:      "CIDRs cover every default provider",
			rules:     []Rule{{Match: []string{"0.0.0.0/0", "::/0"}}},
			gate:      true,
			wantError: true,
		},
		{
			name: "allow before catch-all CIDRs",
			rules: []Rule{
				{Action: ActionAllow, Match: []string{"cloudflare.com"}},
				{Match: []string{"0.0.0.0/0", "::/0"}},
			},
			gate:    true,
			wantLog: true,
		},
		{
			name:      "gate off",
			providers: []string{"https://ip.example.test"},
			rules:     []Rule{{Match: []string{"example.test"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })
			cfg := Config{
				Timezone: TimezoneConfig{Mode: "apply", Gate: tc.gate, ExitIP: "192.0.2.1", Zone: "Europe/Berlin"},
				Firewall: FirewallConfig{Enabled: true},
				Egress:   EgressConfig{Providers: tc.providers},
				Rules:    tc.rules, ExpectedCountries: []string{"DE"},
			}
			err := cfg.Finalize("netgate.yaml")
			if (err != nil) != tc.wantError || err != nil && !strings.Contains(err.Error(), "egress.providers") {
				t.Fatalf("Finalize() = %v, want coverage error = %t", err, tc.wantError)
			}
			if got := strings.Contains(log.String(), "egress.providers"); got != tc.wantLog {
				t.Fatalf("warnings = %q, want coverage warning = %t", log.String(), tc.wantLog)
			}
		})
	}
}

func TestProbeProviderCIDRsUseFirstMatchingRule(t *testing.T) {
	cfg := Config{ExpectedCountries: []string{"DE"}, Rules: []Rule{
		{Action: ActionAllow, Match: []string{"192.0.2.0/25"}},
		{Action: ActionCheck, Match: []string{"192.0.2.0/24", "2001:db8::/32"}},
		{Action: ActionAllow, Match: []string{"2001:db8::1"}},
	}}
	if err := cfg.Finalize("netgate.yaml"); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"192.0.2.42": false, "192.0.2.200": true, "2001:db8::1": true} {
		t.Run(addr, func(t *testing.T) {
			lookup := func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(addr)}, nil
			}
			if some, all := cfg.probeCoverage(context.Background(), "ip.example.test", lookup); some != want || all != want {
				t.Fatalf("coverage: some = %v, all = %v, want %v", some, all, want)
			}
		})
	}
}
