// Package config loads and validates the netgate YAML configuration.
package config

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"netgate/internal/egress"
	"netgate/internal/rules"
)

// Actions a rule (or default_action) can take.
const (
	ActionAllow = "allow" // pass without any country check
	ActionCheck = "check" // pass only if the country check succeeds
	ActionBlock = "block" // always block
)

// Which country a "check" rule compares against the allowed list.
const (
	CheckVisible = "visible" // the country the destination server sees (egress IP)
	CheckSource  = "source"  // the country of the physical uplink (real location)
	CheckBoth    = "both"
)

// What gets written to the event log besides blocked connections.
const (
	LogAllowedNone    = "none"
	LogAllowedWatched = "watched" // allowed connections that matched a rule
	LogAllowedAll     = "all"
)

type Config struct {
	Timezone          TimezoneConfig `yaml:"timezone,omitempty" json:"timezone"`
	Listen            string         `yaml:"listen" json:"listen"`
	ExpectedCountries []string       `yaml:"expected_countries" json:"expected_countries"`
	DefaultAction     string         `yaml:"default_action" json:"default_action"`
	OnUnknownCountry  string         `yaml:"on_unknown_country" json:"on_unknown_country"`
	SystemProxy       bool           `yaml:"system_proxy" json:"system_proxy"`
	Firewall          FirewallConfig `yaml:"firewall" json:"firewall"`
	Jail              JailConfig     `yaml:"jail" json:"jail"`
	UI                UIConfig       `yaml:"ui" json:"ui"`
	Log               LogConfig      `yaml:"log" json:"log"`
	Geo               GeoConfig      `yaml:"geo" json:"geo"`
	Egress            EgressConfig   `yaml:"egress" json:"egress"`
	Rules             []Rule         `yaml:"rules" json:"rules"`

	// Path is the file the config was loaded from; relative paths inside the
	// config are resolved against its directory.
	Path string `yaml:"-" json:"-"`
}

type TimezoneConfig struct {
	Mode   string `yaml:"mode" json:"mode"`
	ExitIP string `yaml:"exit_ip" json:"exit_ip"`
	Zone   string `yaml:"zone" json:"zone"`
	Gate   bool   `yaml:"gate,omitempty" json:"gate"`
}

// ExitAddresses accepts both the original single IP and a comma-separated list.
func (t TimezoneConfig) ExitAddresses() ([]netip.Addr, error) {
	var result []netip.Addr
	for raw := range strings.SplitSeq(t.ExitIP, ",") {
		item := strings.TrimSpace(raw)
		ip, err := netip.ParseAddr(item)
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsGlobalUnicast() {
			return nil, fmt.Errorf("timezone.exit_ip: неверный IP-адрес %q; разделяйте адреса запятыми", item)
		}
		result = append(result, ip.Unmap())
	}
	return result, nil
}

// GateEnabled applies only when netgate is managing the system timezone.
func (t TimezoneConfig) GateEnabled() bool { return t.Mode == "apply" && t.Gate }

func (t TimezoneConfig) MatchesExit(ip netip.Addr) bool {
	exits, err := t.ExitAddresses()
	return err == nil && slices.Contains(exits, ip.Unmap())
}

func (t TimezoneConfig) validate() error {
	switch t.Mode {
	case "", "off":
		return nil
	case "preview", "apply":
	default:
		return errors.New("timezone.mode: off, preview or apply required")
	}
	if _, err := t.ExitAddresses(); err != nil {
		return err
	}
	if !strings.Contains(t.Zone, "/") || strings.HasPrefix(t.Zone, "/") || strings.Contains(t.Zone, "..") {
		return errors.New("timezone.zone: expected Area/City")
	}
	_, err := time.LoadLocation(t.Zone)
	return err
}

// FirewallConfig controls system-wide interception, which sees every program
// and protocol (TCP, UDP, QUIC) but needs root/administrator rights:
// pf on macOS, WinDivert on Windows.
type FirewallConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled"`
	// ResolveInterval: how often watched domains are re-resolved so their
	// addresses are known before any program connects. Default 5m.
	ResolveInterval Duration `yaml:"resolve_interval" json:"resolve_interval"`
	// AllowBrowserDoH lets browsers use their own DNS-over-HTTPS. By default
	// it is blocked so they fall back to the system DNS, which netgate sees;
	// otherwise a browser's lookups are invisible and domain rules can miss.
	AllowBrowserDoH bool `yaml:"allow_browser_doh" json:"allow_browser_doh"`
	// DisableAppRedirect (macOS) turns off sending user TCP of rules limited
	// to apps through netgate; such rules then apply only to proxied and
	// jailed programs, as pf itself cannot tell programs apart.
	DisableAppRedirect bool `yaml:"disable_app_redirect,omitempty" json:"disable_app_redirect"`
}

// JailConfig controls `netgate jail`: programs started in the jail may reach
// the network only through netgate's proxy (macOS sandbox).
type JailConfig struct {
	// AllowLocalhost lets jailed programs reach any localhost port. Off by
	// default because a local proxy of another app would bypass netgate.
	AllowLocalhost  bool  `yaml:"allow_localhost" json:"allow_localhost"`
	AllowLocalPorts []int `yaml:"allow_local_ports" json:"allow_local_ports"`
}

type UIConfig struct {
	// Listen is the web UI address, default 127.0.0.1:8900; "off" disables it.
	Listen string `yaml:"listen" json:"listen"`
}

type LogConfig struct {
	File      string `yaml:"file" json:"file"`
	Allowed   string `yaml:"allowed" json:"allowed"`
	Level     string `yaml:"level" json:"level"`
	MaxSizeMB int    `yaml:"max_size_mb" json:"max_size_mb"`
}

// How the country is chosen when geolocation sources disagree (geo.prefer).
const (
	// GeoLocation: where the exit server physically is — the country of
	// the Cloudflare datacenter that answered, once another source (the
	// offline database, 2ip.io, ipinfo.io…) confirms it; otherwise as
	// GeoCloudflare. Matches what VPN providers and most IP sites report.
	GeoLocation = "location"
	// GeoCloudflare: what Cloudflare says, i.e. exactly the country sites
	// behind Cloudflare (chatgpt.com, claude.ai, …) see.
	GeoCloudflare = "cloudflare"
	// GeoMMDB: the offline database.
	GeoMMDB = "mmdb"
)

type GeoConfig struct {
	MMDB string `yaml:"mmdb" json:"mmdb"`
	// Prefer picks the country used for checks when sources disagree:
	// GeoLocation (default), GeoCloudflare or GeoMMDB. "provider", which
	// versions before 0.4 wrote into every saved config, means the default.
	Prefer string `yaml:"prefer" json:"prefer"`
	// Strict requires both the offline database and the echo service (when
	// both have an answer) to name an allowed country.
	Strict bool `yaml:"strict" json:"strict"`
}

type EgressConfig struct {
	CacheTTL        Duration `yaml:"cache_ttl" json:"cache_ttl"`
	FailTTL         Duration `yaml:"fail_ttl" json:"fail_ttl"`
	ProbeTimeout    Duration `yaml:"probe_timeout" json:"probe_timeout"`
	Providers       []string `yaml:"providers,omitempty" json:"providers"`
	SourceInterface string   `yaml:"source_interface" json:"source_interface"`
}

type Rule struct {
	Name      string   `yaml:"name" json:"name"`
	Action    string   `yaml:"action" json:"action"`
	Countries []string `yaml:"countries,omitempty" json:"countries"`
	Check     string   `yaml:"check" json:"check"`
	// Apps limits the rule to these programs (and anything they start):
	// executable name ("curl"), app bundle ("Terminal"), or full path.
	// Empty means every program.
	Apps  []string `yaml:"apps,omitempty" json:"apps"`
	Match []string `yaml:"match,omitempty" json:"match"`
	Files []string `yaml:"files,omitempty" json:"files"`

	// Matcher is compiled from Match and Files by Finalize.
	Matcher *rules.Matcher `yaml:"-" json:"-"`
}

// Duration accepts Go duration strings such as "90s" or "2m".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Value == "" {
		*d = 0 // unset: use the default
		return nil
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q", n.Line, n.Value)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) String() string {
	if d == 0 {
		return ""
	}
	return time.Duration(d).String()
}

// Load reads, defaults, validates and compiles the configuration at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Finalize(path); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Finalize fills defaults, validates and compiles a config that was decoded
// elsewhere (e.g. from the web UI). path is where it lives or will be saved.
func (c *Config) Finalize(path string) error {
	c.Path = path
	c.setDefaults()
	if err := c.Timezone.validate(); err != nil {
		return err
	}
	if err := c.validate(); err != nil {
		return err
	}
	return c.validateProbeProviders()
}

// Save atomically writes the config as YAML to c.Path.
func (c *Config) Save() error {
	var buf bytes.Buffer
	buf.WriteString("# netgate configuration (written by netgate; see config.example.yaml for comments)\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.Path), ".netgate-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Keep the file's mode and owner: the daemon runs as root, but the user
	// must still be able to edit the config afterwards.
	mode := os.FileMode(0o644)
	if st, err := os.Stat(c.Path); err == nil {
		mode = st.Mode().Perm()
		keepOwner(tmp.Name(), st)
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.Path)
}

func (c *Config) setDefaults() {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8899"
	}
	if c.DefaultAction == "" {
		c.DefaultAction = ActionAllow
	}
	if c.OnUnknownCountry == "" {
		c.OnUnknownCountry = ActionBlock
	}
	if c.Log.File == "" {
		c.Log.File = "logs/events.jsonl"
	}
	if c.Log.Allowed == "" {
		c.Log.Allowed = LogAllowedWatched
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.MaxSizeMB == 0 {
		c.Log.MaxSizeMB = 50
	}
	if c.Geo.MMDB == "" {
		c.Geo.MMDB = "data/country.mmdb"
	}
	if c.Geo.Prefer == "" || c.Geo.Prefer == "provider" {
		c.Geo.Prefer = GeoLocation
	}
	if c.Firewall.ResolveInterval == 0 {
		c.Firewall.ResolveInterval = Duration(5 * time.Minute)
	}
	if c.UI.Listen == "" {
		c.UI.Listen = "127.0.0.1:8900"
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.Name == "" {
			r.Name = fmt.Sprintf("rule-%d", i+1)
		}
		if r.Action == "" {
			r.Action = ActionCheck
		}
		if r.Check == "" {
			r.Check = CheckVisible
		}
	}
}

func (c *Config) validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	var err error
	if c.ExpectedCountries, err = normCountries(c.ExpectedCountries); err != nil {
		add("expected_countries: %v", err)
	}
	if !oneOf(c.DefaultAction, ActionAllow, ActionCheck, ActionBlock) {
		add("default_action: must be allow, check or block, got %q", c.DefaultAction)
	}
	if !oneOf(c.OnUnknownCountry, ActionAllow, ActionBlock) {
		add("on_unknown_country: must be allow or block, got %q", c.OnUnknownCountry)
	}
	if !oneOf(c.Geo.Prefer, GeoLocation, GeoCloudflare, GeoMMDB) {
		add("geo.prefer: must be location, cloudflare or mmdb, got %q", c.Geo.Prefer)
	}
	if !oneOf(c.Log.Allowed, LogAllowedNone, LogAllowedWatched, LogAllowedAll) {
		add("log.allowed: must be none, watched or all, got %q", c.Log.Allowed)
	}
	if !oneOf(c.Log.Level, "debug", "info", "warn", "error") {
		add("log.level: must be debug, info, warn or error, got %q", c.Log.Level)
	}
	for _, p := range c.Jail.AllowLocalPorts {
		if p < 1 || p > 65535 {
			add("jail.allow_local_ports: invalid port %d", p)
		}
	}
	if c.DefaultAction == ActionCheck && len(c.ExpectedCountries) == 0 {
		add("default_action is check but expected_countries is empty")
	}

	seen := map[string]bool{}
	for i := range c.Rules {
		r := &c.Rules[i]
		where := fmt.Sprintf("rules[%d] (%s)", i, r.Name)
		if seen[r.Name] {
			add("%s: duplicate rule name", where)
		}
		seen[r.Name] = true
		if !oneOf(r.Action, ActionAllow, ActionCheck, ActionBlock) {
			add("%s: action must be allow, check or block, got %q", where, r.Action)
		}
		if !oneOf(r.Check, CheckVisible, CheckSource, CheckBoth) {
			add("%s: check must be visible, source or both, got %q", where, r.Check)
		}
		if r.Countries, err = normCountries(r.Countries); err != nil {
			add("%s: countries: %v", where, err)
		}
		if r.Action == ActionCheck && len(r.Countries) == 0 && len(c.ExpectedCountries) == 0 {
			add("%s: no countries and no expected_countries to check against", where)
		}
		if len(r.Match) == 0 && len(r.Files) == 0 && len(r.Apps) == 0 {
			add("%s: needs match entries, files or apps", where)
		}
		r.Matcher = rules.New()
		for _, e := range r.Match {
			if err := r.Matcher.Add(e); err != nil {
				add("%s: %v", where, err)
			}
		}
		for _, f := range r.Files {
			if err := loadListFile(r.Matcher, c.Resolve(f)); err != nil {
				add("%s: %v", where, err)
			}
		}
	}
	return errors.Join(errs...)
}

// validateProbeProviders catches a closed pf gate blocking its own probes.
func (c *Config) validateProbeProviders() error {
	if runtime.GOOS != "darwin" || !c.Firewall.Enabled || !c.Timezone.GateEnabled() {
		return nil
	}
	// Share a timeout across lookups so reloading config is bounded even when
	// DNS is unavailable. Catch-all rules can be checked without DNS.
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	var covered []string
	var blocked, endpoints int
	for _, raw := range egress.ProbeProviders(c.Egress.Providers) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			continue
		}
		endpoints++
		host := u.Hostname()
		some, all := c.probeCoverage(ctx, host, net.DefaultResolver.LookupNetIP)
		if some {
			covered = append(covered, host)
		}
		if all {
			blocked++
		}
	}
	if len(covered) == 0 {
		return nil
	}
	if blocked == endpoints {
		return fmt.Errorf("egress.providers: all IP probe endpoints match check rules and would be blocked by the timezone gate (%s)", strings.Join(covered, ", "))
	}
	slog.Warn("egress.providers: IP probe endpoints match check rules and may be blocked by the timezone gate", "hosts", covered)
	return nil
}

func (c *Config) probeCoverage(ctx context.Context, host string, lookup func(context.Context, string, string) ([]netip.Addr, error)) (some, all bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		blocked := c.probeIPCovered(host, ip)
		return blocked, blocked
	}
	// Track which actions can win in each family until a hostname match or
	// a /0 prefix ends the search. Narrower prefixes may require DNS.
	const (
		check = 1 << iota
		other
	)
	var possible uint8
	for _, v4 := range []bool{true, false} {
		var complete bool
		for _, rule := range c.Rules {
			if len(rule.Apps) > 0 {
				continue
			}
			action := uint8(other)
			if rule.Action == ActionCheck {
				action = check
			}
			if rule.Matcher.MatchHost(host) {
				possible |= action
				complete = true
				break
			}
			for _, prefix := range rule.Matcher.Prefixes() {
				if prefix.Addr().Is4() == v4 {
					possible |= action
					complete = complete || prefix.Bits() == 0
				}
			}
			if complete {
				break
			}
		}
		if !complete {
			possible |= other
		}
	}
	switch possible {
	case check:
		return true, true
	case other:
		return false, false
	}

	ips, err := lookup(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		// Still report a matching hostname when DNS cannot refine the analysis.
		return c.probeIPCovered(host, netip.Addr{}), false
	}
	all = true
	for _, ip := range ips {
		blocked := c.probeIPCovered(host, ip)
		some = some || blocked
		all = all && blocked
	}
	return some, all
}

func (c *Config) probeIPCovered(host string, ip netip.Addr) bool {
	for _, rule := range c.Rules {
		if len(rule.Apps) == 0 && (rule.Matcher.MatchHost(host) || rule.Matcher.MatchIP(ip)) {
			return rule.Action == ActionCheck
		}
	}
	return false
}

// Resolve makes p absolute relative to the config file's directory.
func (c *Config) Resolve(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(filepath.Dir(c.Path), p)
}

// AllDestinations reports whether the rule applies to every destination of
// its apps (it has apps but no match entries or files).
func (r *Rule) AllDestinations() bool {
	return len(r.Apps) > 0 && len(r.Match) == 0 && len(r.Files) == 0
}

// HasAppRules reports whether any rule is limited to specific programs.
func (c *Config) HasAppRules() bool {
	for i := range c.Rules {
		if len(c.Rules[i].Apps) > 0 {
			return true
		}
	}
	return false
}

// RuleCountries returns the countries a rule checks against.
func (c *Config) RuleCountries(r *Rule) []string {
	if len(r.Countries) > 0 {
		return r.Countries
	}
	return c.ExpectedCountries
}

// loadListFile adds one entry per line; blank lines and #-comments are skipped.
func loadListFile(m *rules.Matcher, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if err := m.Add(line); err != nil {
			return fmt.Errorf("%s:%d: %v", path, n, err)
		}
	}
	return sc.Err()
}

func normCountries(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.ToUpper(strings.TrimSpace(c))
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return nil, fmt.Errorf("%q is not an ISO 3166-1 alpha-2 code (e.g. NL, DE, RU)", c)
		}
		out = append(out, c)
	}
	return out, nil
}

func oneOf(v string, opts ...string) bool {
	for _, o := range opts {
		if v == o {
			return true
		}
	}
	return false
}
