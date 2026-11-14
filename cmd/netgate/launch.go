package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"netgate"
	"netgate/internal/config"
	"netgate/internal/geo"
)

// cmdLaunch is what the clickable app / desktop shortcut runs: make sure the
// netgate service is installed and running (asking for administrator rights
// once), then open the web UI in the browser. Errors are shown in a dialog
// because there is no terminal.
func cmdLaunch(args []string) error {
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "config file (default: the per-user netgate folder)")
	noBrowser := fs.Bool("no-browser", false, "do not open the browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	err := launch(*cfgPath, !*noBrowser)
	if err != nil {
		showError(err.Error())
	}
	return err
}

func launch(cfgPath string, openUI bool) error {
	if cfgPath == "" {
		dir, err := appDir()
		if err != nil {
			return err
		}
		cfgPath = filepath.Join(dir, "netgate.yaml")
	}
	if err := ensureConfig(cfgPath); err != nil {
		return fmt.Errorf("не удалось создать настройки %s: %w", cfgPath, err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("ошибка в настройках: %w", err)
	}
	if cfg.UI.Listen == "off" {
		return errors.New("веб-интерфейс выключен в настройках (ui.listen: off)")
	}
	ensureGeoDB(cfg)

	if running, ok := daemonVersion(cfg); !ok || running != fullVersion() {
		// Not running, or running an older build of netgate: (re)install.
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		// Installing the service also (re)starts it with this binary and config.
		if err := installServiceElevated(exe, cfg.Path); err != nil {
			return err
		}
		if !waitVersion(cfg, fullVersion(), 60*time.Second) {
			return fmt.Errorf("netgate не запустился за минуту. Журнал: %s", serviceLogHint(cfg))
		}
	}
	if !openUI {
		return nil
	}
	url, err := loginURL(cfg)
	if err != nil {
		return err
	}
	return openBrowser(url)
}

// appDir is the per-user folder with the config, logs and data.
func appDir() (string, error) {
	var base string
	var err error
	switch runtime.GOOS {
	case "windows":
		base = os.Getenv("LOCALAPPDATA")
		if base == "" {
			base, err = os.UserConfigDir()
		}
	default:
		base, err = os.UserConfigDir() // macOS: ~/Library/Application Support
	}
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "netgate")
	// Created by the user (not the root service) so the user keeps write access.
	for _, d := range []string{dir, filepath.Join(dir, "data"), filepath.Join(dir, "logs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func ensureConfig(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, netgate.ExampleConfig, 0o644)
}

// ensureGeoDB downloads the offline country database once; netgate works
// without it (the online answer is the primary source), so failures are ignored.
func ensureGeoDB(cfg *config.Config) {
	dest := cfg.Resolve(cfg.Geo.MMDB)
	if _, err := os.Stat(dest); err == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, _ = geo.DownloadDBIP(ctx, dest)
}

// daemonVersion asks the running service for its build. ok is false when
// nothing answers, or a netgate with another config (another token) does —
// reinstalling the service with this config replaces it.
func daemonVersion(cfg *config.Config) (string, bool) {
	c := http.Client{Timeout: 2 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "http://"+cfg.UI.Listen+"/api/status", nil)
	if tok, err := readToken(cfg); err == nil {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var st struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return "", false
	}
	return st.Version, true
}

func waitVersion(cfg *config.Config, want string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if v, ok := daemonVersion(cfg); ok && v == want {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func readToken(cfg *config.Config) (string, error) {
	b, err := os.ReadFile(cfg.Resolve("data/ui-token"))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func loginURL(cfg *config.Config) (string, error) {
	tok, err := readToken(cfg)
	if err != nil {
		return "", fmt.Errorf("не удалось прочитать ключ веб-интерфейса: %w", err)
	}
	return fmt.Sprintf("http://%s/?token=%s", cfg.UI.Listen, tok), nil
}

// isClickLaunch reports whether netgate was started by a double-click
// (macOS app bundle or the Windows GUI build) rather than from a terminal.
func isClickLaunch() bool {
	if len(os.Args) != 1 {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return strings.Contains(exe, ".app/Contents/MacOS/") ||
		strings.HasPrefix(strings.ToLower(filepath.Base(exe)), "netgate-app")
}
