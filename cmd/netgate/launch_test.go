package main

import (
	"os"
	"path/filepath"
	"testing"

	"netgate/internal/config"
)

// The one-click launcher writes the embedded example as the first config:
// it must load, enable the firewall and the UI, and not watch Anthropic
// (that would cut off Claude Code whenever the VPN is in another country).
func TestEmbeddedConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netgate", "netgate.yaml")
	if err := ensureConfig(path); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("embedded config does not load: %v", err)
	}
	if !cfg.Firewall.Enabled || cfg.UI.Listen == "off" || len(cfg.Rules) == 0 {
		t.Fatalf("unexpected defaults: firewall=%v ui=%q rules=%d", cfg.Firewall.Enabled, cfg.UI.Listen, len(cfg.Rules))
	}
	for _, r := range cfg.Rules {
		for _, h := range []string{"claude.ai", "api.anthropic.com"} {
			if r.Matcher.MatchHost(h) || r.AllDestinations() {
				t.Errorf("rule %s would block %s by default", r.Name, h)
			}
		}
	}
	// A second call must not overwrite the user's edits.
	os.WriteFile(path, []byte("expected_countries: [DE]\n"), 0o644)
	if err := ensureConfig(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "expected_countries: [DE]\n" {
		t.Error("ensureConfig overwrote an existing config")
	}
}
