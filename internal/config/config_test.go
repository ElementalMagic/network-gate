package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A config saved with unset durations must load again (the web UI saves whole configs).
func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netgate.yaml")
	if err := os.WriteFile(path, []byte("expected_countries: [nl]\nrules:\n  - name: t\n    apps: [ghostty]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Egress.CacheTTL = 0
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(path)
	if err != nil {
		t.Fatalf("reload after save: %v", err)
	}
	if c2.ExpectedCountries[0] != "NL" || !c2.Rules[0].AllDestinations() || time.Duration(c2.Firewall.ResolveInterval) != 5*time.Minute {
		t.Fatalf("unexpected round trip: %+v", c2)
	}
}
