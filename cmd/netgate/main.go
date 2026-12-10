// Command netgate blocks connections to watched destinations unless they
// would leave the machine from an allowed country. It enforces through a local
// HTTP/SOCKS5 proxy, the system firewall (pf on macOS, WinDivert on Windows)
// and a sandbox for selected programs, and serves a web UI.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"netgate/internal/checkconn"
	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/geo"
	"netgate/internal/localproxy"
	"netgate/internal/policy"
	"netgate/internal/power"
	"netgate/internal/service"
	"netgate/internal/sysproxy"
)

const usage = `netgate — blocks traffic to watched destinations unless it leaves from an allowed country

Usage:
  netgate run    [-config netgate.yaml] [-system-proxy]   start the daemon: proxy, firewall (if enabled), web UI
  netgate launch [-config file]                           one click: install/start the service if needed, open the web UI
  netgate ui     [-config netgate.yaml]                   open the web UI
  netgate tray   [-config file]                           Windows: icon in the notification area (state, pause, open the UI)
  netgate check  [-config netgate.yaml] host[:port]       evaluate a destination without connecting
  netgate status [-config netgate.yaml]                   show real and visible country
  netgate jail   [-config netgate.yaml] -- cmd [args]     macOS: run a program whose only network path is netgate
  netgate shell  [-config netgate.yaml]                   macOS: your shell in the jail (use as the terminal's command)
  netgate service install|uninstall [-config netgate.yaml]  start netgate at boot (root/Administrator)
  netgate geo-update [-config netgate.yaml]               download the offline country database (DB-IP Lite)
  netgate sysproxy-restore [-config netgate.yaml]         restore macOS proxy settings after a crash
`

// Probe targets used to describe "where the internet sees us" in general.
var defaultRouteProbes = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}

func main() {
	if isClickLaunch() {
		if err := cmdLaunch(nil); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "run":
		err = cmdRun(args)
	case "ui":
		err = cmdUI(args)
	case "launch":
		err = cmdLaunch(args)
	case "tray":
		err = cmdTray(args)
	case "jail":
		err = cmdJail(args)
	case "shell":
		err = cmdShell(args)
	case "service":
		err = cmdService(args)
	case "check":
		err = cmdCheck(args)
	case "status":
		err = cmdStatus(args)
	case "geo-update":
		err = cmdGeoUpdate(args)
	case "sysproxy-restore":
		err = cmdSysproxyRestore(args)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "netgate:", err)
		os.Exit(1)
	}
}

type app struct {
	cfg    *config.Config
	log    *slog.Logger
	db     geo.CountryDB
	dbInfo string
	prober *egress.Prober
	events *eventlog.Writer
	engine *policy.Engine

	powerState          atomic.Pointer[power.Event]
	powerChanged        chan struct{}
	powerFirewall       func(context.Context, bool) error
	routeConfigChanged  chan struct{}
	defaultRouteChanged chan struct{}
	systemZoneChanged   chan struct{}
	zoneGate            *zoneGate
	zoneGateChanged     func()
	closeZoneFirewall   func(context.Context) error
	routeFirewall       func(context.Context, string, int) error
	checks              *checkconn.Registry
}

// openServiceLog appends to path, starting over once it exceeds 20 MB.
func openServiceLog(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if st, err := os.Stat(path); err == nil && st.Size() > 20<<20 {
		_ = os.Rename(path, path+".1")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
}

func newFlags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	return fs, fs.String("config", "netgate.yaml", "path to the config file")
}

func loadConfig(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("config %s not found (start from config.example.yaml: cp config.example.yaml netgate.yaml)", path)
	}
	return cfg, err
}

func setup(cfgPath string, withEvents bool) (*app, error) {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.Log.Level))
	var out io.Writer = os.Stderr
	if service.IsService() && runtime.GOOS == "windows" {
		// The Windows service manager discards console output (launchd on
		// macOS redirects it to /var/log/netgate.log itself).
		if f, err := openServiceLog(cfg.Resolve("logs/netgate.log")); err == nil {
			out = f
		}
	}
	a := &app{cfg: cfg, log: slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level}))}

	if mmdb, err := geo.OpenMMDB(cfg.Resolve(cfg.Geo.MMDB)); err == nil {
		a.db, a.dbInfo = mmdb, mmdb.BuildInfo()
	} else {
		a.log.Warn("offline country database not available; relying on the echo service's country (run `netgate geo-update`)", "path", cfg.Resolve(cfg.Geo.MMDB))
	}

	a.prober = egress.New(egress.Config{
		CacheTTL:        time.Duration(cfg.Egress.CacheTTL),
		FailTTL:         time.Duration(cfg.Egress.FailTTL),
		ProbeTimeout:    time.Duration(cfg.Egress.ProbeTimeout),
		Providers:       cfg.Egress.Providers,
		SourceInterface: cfg.Egress.SourceInterface,
		Prefer:          proberPrefer(cfg),
		Logger:          a.log,
	}, a.db)

	if withEvents {
		a.events, err = eventlog.Open(cfg.Resolve(cfg.Log.File), int64(cfg.Log.MaxSizeMB)<<20, 1000)
		if err != nil {
			return nil, fmt.Errorf("event log: %w", err)
		}
	}
	a.engine = policy.New(cfg, a.prober, a.db, a.events, a.log)
	return a, nil
}

// proberPrefer translates geo.prefer for the prober.
func proberPrefer(cfg *config.Config) string {
	switch cfg.Geo.Prefer {
	case config.GeoCloudflare:
		return egress.PreferProvider
	case config.GeoMMDB:
		return egress.PreferDB
	}
	return egress.PreferLocation
}

func cmdCheck(args []string) error {
	fs, cfgPath := newFlags("check")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: netgate check host[:port]")
	}
	host, port, err := splitTarget(fs.Arg(0))
	if err != nil {
		return err
	}
	a, err := setup(*cfgPath, false)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := a.engine.Evaluate(ctx, policy.Request{Backend: "check", Proto: "check", Host: host, Port: port})
	out, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(out))
	verdict := "ALLOW"
	if !res.Allow {
		verdict = "BLOCK"
	}
	fmt.Printf("\n%s %s:%d — %s\n", verdict, host, port, res.Reason)
	return nil
}

func cmdStatus(args []string) error {
	fs, cfgPath := newFlags("status")
	fs.Parse(args)
	a, err := setup(*cfgPath, false)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fmt.Printf("config:              %s\n", a.cfg.Path)
	fmt.Printf("expected countries:  %s (default_action: %s, on_unknown_country: %s)\n",
		strings.Join(a.cfg.ExpectedCountries, ", "), a.cfg.DefaultAction, a.cfg.OnUnknownCountry)
	for _, r := range a.cfg.Rules {
		fmt.Printf("  rule %-16s action=%-5s check=%-7s countries=%s entries=%d\n",
			r.Name, r.Action, r.Check, strings.Join(a.cfg.RuleCountries(&r), ","), r.Matcher.Len())
	}
	if a.dbInfo != "" {
		fmt.Printf("country database:    %s\n", a.dbInfo)
	} else {
		fmt.Printf("country database:    none (run `netgate geo-update`)\n")
	}
	fmt.Println()
	if src, err := a.prober.Source(ctx); err != nil {
		fmt.Printf("source (real):       unknown: %v\n", err)
	} else {
		fmt.Printf("source (real):       %s  %s via %s\n%s", orUnknown(src.Country), src.PublicIP, src.Interface, fmtOpinions(src))
	}
	for _, dst := range defaultRouteProbes {
		label := fmt.Sprintf("visible (IPv%d):", map[bool]int{true: 4, false: 6}[dst.Is4()])
		if vis, err := a.prober.Visible(ctx, dst); err != nil {
			fmt.Printf("%-20s unknown: %v\n", label, err)
		} else {
			fmt.Printf("%-20s %s  %s via %s (%s)\n%s", label, orUnknown(vis.Country), vis.PublicIP, vis.Interface, vis.CountrySource, fmtOpinions(vis))
		}
	}
	// A VPN app in "system proxy" mode: what browsers that use it show.
	proxies, _ := localproxy.System()
	for _, p := range proxies {
		scheme := "http"
		if p.Kind == "socks" {
			scheme = "socks5"
		}
		if vis, err := a.prober.Proxy(ctx, scheme+"://"+p.Addr.String()); err != nil {
			fmt.Printf("%-20s %s: unknown: %v\n", "via local proxy:", p, err)
		} else {
			fmt.Printf("%-20s %s  %s via %s (%s)\n%s", "via local proxy:", orUnknown(vis.Country), vis.PublicIP, p, vis.CountrySource, fmtOpinions(vis))
		}
	}
	return nil
}

// fmtOpinions lists what each geolocation source says, indented.
func fmtOpinions(info egress.Info) string {
	if len(info.Opinions) == 0 {
		return ""
	}
	parts := make([]string, len(info.Opinions))
	for i, o := range info.Opinions {
		parts[i] = o.Source + "=" + o.Country
		if o.Detail != "" {
			parts[i] += "(" + o.Detail + ")"
		}
	}
	return "                     sources: " + strings.Join(parts, " ") + "\n"
}

func cmdGeoUpdate(args []string) error {
	fs, cfgPath := newFlags("geo-update")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	dest := cfg.Resolve(cfg.Geo.MMDB)
	url, err := geo.DownloadDBIP(ctx, dest)
	if err != nil {
		return err
	}
	db, err := geo.OpenMMDB(dest)
	if err != nil {
		return err
	}
	defer db.Close()
	fmt.Printf("saved %s\n  from %s\n  %s\n  IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0\n", dest, url, db.BuildInfo())
	return nil
}

func cmdSysproxyRestore(args []string) error {
	fs, cfgPath := newFlags("sysproxy-restore")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if err := sysproxy.Restore(cfg.Resolve("data/sysproxy-state.json")); err != nil {
		return err
	}
	fmt.Println("system proxy settings restored")
	return nil
}

// splitTarget parses "host", "host:port", "[v6]:port" or a bare IPv6 address.
func splitTarget(s string) (string, uint16, error) {
	host, portStr := s, "443"
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		var err error
		if host, portStr, err = net.SplitHostPort(s); err != nil {
			return "", 0, err
		}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, uint16(port), nil
}

func orUnknown(cc string) string {
	if cc == "" {
		return "??"
	}
	return cc
}
