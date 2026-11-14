package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"netgate"
	"netgate/internal/backend"
	"netgate/internal/config"
	"netgate/internal/geo"
	"netgate/internal/policy"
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
	cfg, err := launchConfig(cfgPath)
	if err != nil {
		return err
	}
	exe, err := selfPath()
	if err != nil {
		return err
	}
	if running, ok := daemonVersion(cfg); !ok || running != fullVersion() {
		// Not running, or running an older build of netgate: (re)install.
		// A tray icon of another build would announce the restart as a
		// failure, so it goes first; this build's icon replaces it.
		closedTray := stopOtherTray(exe)
		if err := installService(cfg, exe); err != nil {
			if closedTray {
				startTray(cfg, exe, false) // keep showing whatever still runs
			}
			return err
		}
		ensureShortcuts(exe)
	}
	startTray(cfg, exe, true)
	if !openUI {
		return nil
	}
	return openUIInBrowser(cfg)
}

// launchConfig loads the config at cfgPath (default: the per-user netgate
// folder), creating it on the first start.
func launchConfig(cfgPath string) (*config.Config, error) {
	if cfgPath == "" {
		dir, err := appDir()
		if err != nil {
			return nil, err
		}
		cfgPath = filepath.Join(dir, "netgate.yaml")
	}
	if err := ensureConfig(cfgPath); err != nil {
		return nil, fmt.Errorf("не удалось создать настройки %s: %w", cfgPath, err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, fmt.Errorf("ошибка в настройках: %w", err)
	}
	if abs, err := filepath.Abs(cfg.Path); err == nil {
		cfg.Path = abs
	}
	if cfg.UI.Listen == "off" {
		return nil, errors.New("веб-интерфейс выключен в настройках (ui.listen: off)")
	}
	ensureGeoDB(cfg)
	return cfg, nil
}

func selfPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(exe)
}

// installService installs (or reinstalls) and starts the service with exe
// and cfg, asking for administrator rights, and waits until it answers.
func installService(cfg *config.Config, exe string) error {
	if err := installServiceElevated(exe, cfg.Path); err != nil {
		return err
	}
	if !waitVersion(cfg, fullVersion(), 60*time.Second) {
		return fmt.Errorf("netgate не запустился за минуту. Журнал: %s", serviceLogHint(cfg))
	}
	return nil
}

func openUIInBrowser(cfg *config.Config) error {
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
	st, err := fetchStatus(cfg)
	if err != nil {
		return "", false
	}
	return st.Version, true
}

// daemonStatus is the part of /api/status the launcher and the tray read.
type daemonStatus struct {
	Version   string            `json:"version"`
	RuleCount int               `json:"rule_count"`
	Backends  []backend.Status  `json:"backends"`
	Pause     policy.PauseState `json:"pause"`
}

// errUnauthorized: a netgate answers, but not with this config's token.
var errUnauthorized = errors.New("netgate answers with another access key")

var daemonHTTP = &http.Client{Timeout: 2 * time.Second}

func fetchStatus(cfg *config.Config) (*daemonStatus, error) {
	var st daemonStatus
	if err := daemonCall(cfg, http.MethodGet, "/api/status", nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// daemonCall sends an API request with the web UI token; body, if not nil,
// is sent as JSON, and the answer is decoded into out, if not nil.
func daemonCall(cfg *config.Config, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://"+cfg.UI.Listen+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok, err := readToken(cfg); err == nil {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := daemonHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return errUnauthorized
	case resp.StatusCode != http.StatusOK:
		var e struct {
			Error string `json:"error"`
		}
		if json.NewDecoder(resp.Body).Decode(&e) == nil && e.Error != "" {
			return errors.New(e.Error)
		}
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	case out != nil:
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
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
