package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTimezoneOptIn(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	for _, tc := range []struct {
		text  string
		valid bool
	}{
		{"timezone: {mode: preview, exit_ip: 192.0.2.1, zone: Europe/Berlin}", true},
		{"timezone: {mode: apply, exit_ip: '192.0.2.1, 2001:db8::1', zone: Europe/Berlin}", true},
		{"timezone: {mode: apply, exit_ip: '192.0.2.1, invalid', zone: Europe/Berlin}", false},
		{"timezone: {mode: apply, exit_ip: '192.0.2.1,', zone: Europe/Berlin}", false},
		{"timezone: {mode: apply, exit_ip: invalid, zone: Europe/Berlin}", false},
		{"timezone: {mode: apply, exit_ip: 192.0.2.1, zone: ../Berlin}", false},
		{"timezone: {mode: apply, exit_ip: 192.0.2.1, zone: Local}", false},
		{"timezone: {mode: apply, exit_ip: 192.0.2.1, zone: Europe/Berlin, gate: true}", true},
		{"timezone: {mode: apply, exit_ip: invalid, zone: Europe/Berlin, gate: true}", false},
		{"timezone: {mode: apply, exit_ip: 192.0.2.1, zone: Europe/Berlin, gate: maybe}", false},
		{"timezone: {mode: off, gate: true}", true},
		{"timezone: {mode: bogus}", false}, {"{}", true}} {
		if err := os.WriteFile(p, []byte(tc.text), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(p)
		if (err == nil) != tc.valid {
			t.Errorf("%s: %v", tc.text, err)
		}
	}
}
