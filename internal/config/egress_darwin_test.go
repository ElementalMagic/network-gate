package config

import (
	"bytes"
	"log/slog"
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
