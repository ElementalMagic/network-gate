package main

import (
	"context"
	"errors"
	"netgate/internal/config"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTimezoneRepairsDriftWhileVPNStaysConnected(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "apply", ExitIP: "192.0.2.1", Zone: "Europe/Berlin"}
	home := clockState{"Europe/Moscow", true}
	want := clockState{cfg.Zone, false}
	current := home
	writes := 0
	c := zoneController{path: filepath.Join(t.TempDir(), "saved"), read: func() (clockState, error) { return current, nil }, set: func(s clockState) error { current = s; writes++; return nil }}
	step := func(ip string) {
		t.Helper()
		if _, err := c.step(cfg, ip); err != nil {
			t.Fatal(err)
		}
	}
	step(cfg.ExitIP)
	step(cfg.ExitIP)
	step(cfg.ExitIP)
	if writes != 1 || current != want {
		t.Fatalf("initial apply: %d writes, state %+v", writes, current)
	}
	current = clockState{home.Zone, false} // timed changed the zone, not the auto preference
	step(cfg.ExitIP)
	step(cfg.ExitIP)
	if current != want || writes != 2 {
		t.Fatalf("unrepaired drift or redundant writes: %d writes, state %+v", writes, current)
	}
	current = clockState{home.Zone, false}
	step("")
	step("")
	if current != want || writes != 3 {
		t.Fatalf("unknown probes did not preserve and repair the configured zone: %+v, %d writes", current, writes)
	}
	step("198.51.100.1")
	step("")
	step("198.51.100.1")
	if current != want {
		t.Fatal("unknown probe did not break the mismatch streak", current)
	}
	step("198.51.100.2")
	if current != home {
		t.Fatalf("two successful mismatches did not restore original settings: %+v", current)
	}
}

func TestTimezoneTwoExits(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "apply", ExitIP: "192.0.2.1, 192.0.2.2", Zone: "Europe/Berlin"}
	home := clockState{"Europe/Moscow", true}
	cur := home
	writes := 0
	c := zoneController{path: filepath.Join(t.TempDir(), "saved"), read: func() (clockState, error) { return cur, nil }, set: func(s clockState) error { cur = s; writes++; return nil }}
	step := func(ip string) {
		t.Helper()
		if _, err := c.step(cfg, ip); err != nil {
			t.Fatal(err)
		}
	}
	step("192.0.2.2")
	step("192.0.2.2")
	if cur.Zone != cfg.Zone {
		t.Fatal("second listed exit did not apply zone", cur)
	}
	step("192.0.2.1")
	step("192.0.2.1")
	if cur.Zone != cfg.Zone || writes != 1 {
		t.Fatal("unexpected write switching between listed exits", cur, writes)
	}
	step("192.0.2.12")
	step("192.0.2.12")
	if cur != home || writes != 2 {
		t.Fatal("unlisted exit did not restore", cur, writes)
	}
}

func TestTimezoneLifecycle(t *testing.T) {
	cfg := config.TimezoneConfig{Mode: "preview", ExitIP: "192.0.2.1", Zone: "Europe/Berlin"}
	home := clockState{"Europe/Moscow", true}
	current := home
	writes := 0
	path := filepath.Join(t.TempDir(), "saved")
	newController := func() *zoneController {
		return &zoneController{path: path, read: func() (clockState, error) { return current, nil }, set: func(s clockState) error { writes++; current = s; return nil }}
	}
	c := newController()
	step := func(ip string) {
		t.Helper()
		if _, err := c.step(cfg, ip); err != nil {
			t.Fatal(err)
		}
	}
	step(cfg.ExitIP)
	step(cfg.ExitIP)
	if writes != 0 {
		t.Fatal("preview changed clock")
	}
	cfg.Mode = "apply"
	step(cfg.ExitIP)
	if writes != 0 {
		t.Fatal("no debounce")
	}
	step(cfg.ExitIP)
	if current != (clockState{cfg.Zone, false}) {
		t.Fatal(current)
	}
	c = newController()
	step("")
	if current.Zone != cfg.Zone {
		t.Fatal("transient error reset clock")
	}
	step("")
	if current.Zone != cfg.Zone {
		t.Fatal("unknown exit after restart restored the original zone", current)
	}
	step("198.51.100.1")
	step("198.51.100.1")
	if current != home {
		t.Fatal("recovery after restart", current)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("journal not cleared", err)
	}
	step(cfg.ExitIP)
	step(cfg.ExitIP)
	c.set = func(clockState) error { return errors.New("restore failed") }
	cfg.Mode = "off"
	if _, err := c.step(cfg, ""); err == nil {
		t.Fatal("restore failure hidden")
	}
	c = newController()
	step("")
	if current != home {
		t.Fatal("failed restore lost journal")
	}
}

func TestWatchZoneDirSeesLocaltimeReplacement(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	done := make(chan error, 1)
	changes := make(chan struct{}, 1)
	go func() {
		done <- watchZoneDir(ctx, dir, func() {
			select {
			case changes <- struct{}{}:
			default:
			}
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	temp, final := filepath.Join(dir, "new-localtime"), filepath.Join(dir, "localtime")
	if err := os.Symlink("/zoneinfo/Europe/Berlin", final); err != nil {
		t.Fatal(err)
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	// Keep replacing a temporary symlink in case the first change predated
	// registration of the watch.
	for {
		select {
		case <-ctx.Done():
			t.Fatal("no notification when replacing localtime")
		case <-changes:
			return
		case <-ticker.C:
			if err := os.Symlink("/zoneinfo/Europe/Berlin", temp); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(temp, final); err != nil {
				t.Fatal(err)
			}
		}
	}
}
