package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeoPrefer(t *testing.T) {
	for in, want := range map[string]string{
		"":           GeoLocation,
		"provider":   GeoLocation, // what versions before 0.4 wrote into every saved config
		"location":   GeoLocation,
		"cloudflare": GeoCloudflare,
		"mmdb":       GeoMMDB,
	} {
		path := filepath.Join(t.TempDir(), "netgate.yaml")
		yaml := "expected_countries: [NL]\n"
		if in != "" {
			yaml += "geo:\n  prefer: " + in + "\n"
		}
		if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("prefer %q: %v", in, err)
		}
		if cfg.Geo.Prefer != want {
			t.Errorf("prefer %q → %q, want %q", in, cfg.Geo.Prefer, want)
		}
	}
	path := filepath.Join(t.TempDir(), "netgate.yaml")
	os.WriteFile(path, []byte("geo:\n  prefer: maxmind\n"), 0o644)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "location, cloudflare or mmdb") {
		t.Fatalf("invalid prefer: err = %v", err)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Geo.Prefer != GeoLocation {
		t.Fatalf("example geo.prefer = %q", cfg.Geo.Prefer)
	}
}
