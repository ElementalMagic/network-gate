package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"netgate/internal/config"
	"netgate/internal/service"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Keep the journal in a root-owned directory, never in the user-editable config directory.
const zoneJournal = "/var/db/netgate-timezone.json"
const autoDomain = "/Library/Preferences/com.apple.timezone.auto"

type clockState struct {
	Zone string
	Auto bool
}
type zoneController struct {
	path        string
	read        func() (clockState, error)
	set         func(clockState) error
	config      config.TimezoneConfig
	candidate   string
	stable      string
	lastMessage string
}

func newZoneController() *zoneController {
	return &zoneController{path: zoneJournal, read: readClock, set: setClock}
}

func (c *zoneController) base() (clockState, bool, error) {
	var s clockState
	b, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	if err = json.Unmarshal(b, &s); err != nil {
		return s, false, err
	}
	if !zoneNameOK(s.Zone) {
		return s, false, fmt.Errorf("invalid saved timezone: %q", s.Zone)
	}
	return s, true, nil
}
func zoneNameOK(zone string) bool {
	if zone == "" || zone == "Local" || strings.HasPrefix(zone, "-") || strings.HasPrefix(zone, "/") || strings.Contains(zone, "..") {
		return false
	}
	_, err := time.LoadLocation(zone)
	return err == nil
}
func (c *zoneController) save(s clockState) error {
	f, err := os.CreateTemp(filepath.Dir(c.path), ".netgate-timezone-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(s)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), c.path)
}
func (c *zoneController) restore() (bool, error) {
	before, exists, err := c.base()
	if err != nil || !exists {
		return false, err
	}
	if err = c.set(before); err != nil {
		return false, err
	}
	return true, os.Remove(c.path)
}

// Two consecutive successful observations confirm a change of exit.
func (c *zoneController) step(cfg config.TimezoneConfig, ip string) (string, error) {
	clockConfig := cfg
	clockConfig.Gate = false
	if c.config != clockConfig {
		c.config, c.candidate, c.stable = clockConfig, "", ""
	}
	// Leaving apply mode is explicit; don't wait for two probes to restore.
	if cfg.Mode != "apply" {
		restored, err := c.restore()
		if err != nil {
			return "", err
		}
		if restored {
			c.lastMessage = ""
		}
		if cfg.Mode != "preview" {
			if restored {
				return "исходный пояс восстановлен", nil
			}
			return "", nil
		}
	}
	actual, err := netip.ParseAddr(ip)
	if err != nil {
		c.candidate = ""
		return c.reassert(cfg)
	}
	outcome := "mismatch"
	if cfg.MatchesExit(actual) {
		outcome = "match"
	}
	if outcome == c.stable {
		c.candidate = ""
		return c.reassert(cfg)
	}
	if c.candidate != outcome {
		c.candidate = outcome
		return c.reassert(cfg)
	}
	msg := ""
	if cfg.Mode == "preview" {
		msg = "проба: вернул бы исходный часовой пояс"
		if outcome == "match" {
			msg = "проба: выбрал бы " + cfg.Zone
		}
	} else if outcome == "mismatch" {
		ok, err := c.restore()
		if err != nil {
			return "", err
		}
		if ok {
			msg = "исходный пояс восстановлен"
		}
	} else {
		_, exists, err := c.base()
		if err != nil {
			return "", err
		}
		if !exists {
			s, err := c.read()
			if err != nil {
				return "", err
			}
			if err = c.save(s); err != nil {
				return "", err
			}
		}
		if err := c.set(clockState{cfg.Zone, false}); err != nil {
			_, rollbackErr := c.restore()
			return "", errors.Join(err, rollbackErr)
		}
		msg = "установлен пояс " + cfg.Zone
	}
	c.stable = outcome
	return msg, nil
}

// macOS can replace /etc/localtime even while automatic timezone is off.
func (c *zoneController) reassert(cfg config.TimezoneConfig) (string, error) {
	if cfg.Mode != "apply" || c.stable != "match" {
		return "", nil
	}
	current, err := c.read()
	if err != nil {
		return "", err
	}
	want := clockState{Zone: cfg.Zone}
	if current == want {
		return "", nil
	}
	if err := c.set(want); err != nil {
		return "", err
	}
	return "повторно установлен пояс " + cfg.Zone, nil
}

func zoneCmd(path string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", filepath.Base(path), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
func readSystemZone() (string, error) {
	link, err := os.Readlink("/etc/localtime")
	if err != nil {
		return "", err
	}
	_, zone, ok := strings.Cut(link, "/zoneinfo/")
	if !ok {
		return "", fmt.Errorf("unknown /etc/localtime: %q", link)
	}
	return zone, nil
}

func readClock() (clockState, error) {
	var s clockState
	zone, err := readSystemZone()
	if err != nil {
		return s, err
	}
	if !zoneNameOK(zone) {
		return s, fmt.Errorf("invalid timezone: %q", zone)
	}
	s.Zone = zone
	value, err := zoneCmd("/usr/bin/defaults", "read", autoDomain, "Active")
	if err != nil {
		return s, err
	}
	switch value {
	case "1":
		s.Auto = true
	case "0":
	default:
		return s, fmt.Errorf("unknown automatic timezone setting: %q", value)
	}
	return s, nil
}
func setAuto(on bool) error {
	v := "false"
	if on {
		v = "true"
	}
	_, err := zoneCmd("/usr/bin/defaults", "write", autoDomain, "Active", "-bool", v)
	return err
}
func setClock(want clockState) error {
	if !zoneNameOK(want.Zone) {
		return fmt.Errorf("invalid timezone %q", want.Zone)
	}
	cur, err := readClock()
	if err != nil {
		return err
	}
	if cur == want {
		return nil
	}
	if cur.Auto && (cur.Zone != want.Zone || !want.Auto) {
		if err = setAuto(false); err != nil {
			return err
		}
		cur.Auto = false
	}
	if cur.Zone != want.Zone {
		if _, err = zoneCmd("/usr/sbin/systemsetup", "-settimezone", want.Zone); err != nil {
			return err
		}
	}
	if want.Auto != cur.Auto {
		if err = setAuto(want.Auto); err != nil {
			return err
		}
	}
	got, err := readClock()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("timezone read-back: got %+v, want %+v", got, want)
	}
	return nil
}
func (c *zoneController) observe(a *app, cfg config.TimezoneConfig, ip string) {
	// Only the installed daemon owns the system clock and its recovery journal.
	if !service.IsService() || os.Geteuid() != 0 {
		if cfg.Mode == "apply" && c.lastMessage != "service" {
			a.log.Warn("timezone apply requires the installed macOS service")
			c.lastMessage = "service"
		}
		return
	}
	msg, err := c.step(cfg, ip)
	c.report(a, msg, err)
}

func (c *zoneController) repair(a *app, cfg config.TimezoneConfig) {
	cfg.Gate = false
	if cfg == c.config {
		msg, err := c.reassert(cfg)
		c.report(a, msg, err)
	}
}

func (c *zoneController) report(a *app, msg string, err error) {
	if err != nil {
		if err.Error() != c.lastMessage {
			a.log.Warn("timezone", "err", err)
		}
		c.lastMessage = err.Error()
		return
	}
	c.lastMessage = ""
	if msg != "" {
		a.log.Info("timezone", "action", msg)
	}
}
