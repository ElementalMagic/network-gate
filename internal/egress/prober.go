package egress

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netgate/internal/geo"
)

const (
	defaultCacheTTL      = 30 * time.Second
	defaultFailTTL       = 10 * time.Second
	defaultProbeTimeout  = 5 * time.Second
	defaultWatchInterval = 2 * time.Second

	// Where an IP address is located rarely changes, so the geolocation
	// services' opinions are remembered per address for a long time; only
	// a new address (another VPN server) is looked up again.
	geoCacheTTL     = 6 * time.Hour
	geoFailTTL      = 2 * time.Minute
	geoCacheMax     = 256
	geoLookupBudget = 3 * time.Second
)

// defaultProviders: Cloudflare's trace endpoint first — it returns the
// country Cloudflare assigns to the caller, which is exactly what the many
// sites behind Cloudflare (chatgpt.com, openai.com, …) see. api.country.is
// often reports the registration country of hosting ranges, so it is late.
var defaultProviders = []string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"https://ipinfo.io/json",
	"https://ipwho.is/",
	"https://ifconfig.co/json",
	"https://api.country.is/",
	"https://api64.ipify.org?format=json",
}

// ProbeProviders returns the configured IP echo URLs, or the built-in
// defaults when none are configured.
func ProbeProviders(configured []string) []string {
	if len(configured) == 0 {
		return slices.Clone(defaultProviders)
	}
	return slices.Clone(configured)
}

// defaultGeoServices are asked where the caller is when the echo service and
// the offline database do not confirm the country of the Cloudflare
// datacenter that answered (see PreferLocation). Each returns the caller's
// IP and ISO country code; they see the same address the echo service saw.
var defaultGeoServices = []string{
	"https://api.2ip.io/",
	"https://ipinfo.io/json",
	"https://ifconfig.co/json", // MaxMind GeoLite2
	"https://api.ip.sb/geoip",
}

// Prober finds out which public IP and country a remote server sees for each
// network interface, and caches the answers. It is safe for concurrent use.
type Prober struct {
	cfg Config
	db  geo.CountryDB
	log *slog.Logger

	prefer atomic.Pointer[string] // PreferLocation, PreferProvider or PreferDB

	// Seams replaced in tests.
	probeFn     func(ctx context.Context, k key) (echo, error)
	geoFn       func(ctx context.Context, k key, pub netip.Addr) []Opinion
	routeFn     func(dst netip.Addr) (string, netip.Addr, error)
	physicalFn  func(preferred string) (string, error)
	fingerprint func() (string, error)
	now         func() time.Time

	mu       sync.Mutex
	cache    map[key]entry
	inflight map[key]*call
	gen      uint64 // bumped by Invalidate; probes started before that are not cached
	srcIface string // physical interface last resolved for Source
	geoCache map[netip.Addr]geoEntry
}

// key is a path out of this machine: an interface and IP family, or a local
// proxy (proxy is its URL, iface a display name and family 0).
type key struct {
	iface  string
	family int
	proxy  string
}

func ifaceKey(iface string, family int) key { return key{iface: iface, family: family} }

func (k key) String() string {
	if k.proxy != "" {
		return k.iface
	}
	return fmt.Sprintf("%s/IPv%d", k.iface, k.family)
}

type geoEntry struct {
	ops     []Opinion
	expires time.Time
}

type entry struct {
	info    Info
	err     error
	expires time.Time
}

// call is one in-flight probe shared by every concurrent caller of its key.
// It runs detached from any single caller and is cancelled once all of its
// waiters have given up.
type call struct {
	done    chan struct{}
	info    Info
	err     error
	gen     uint64
	waiters int
	cancel  context.CancelFunc
}

// New returns a Prober. db may be nil when no offline country database is
// available; countries reported by the echo services are used then.
func New(cfg Config, db geo.CountryDB) *Prober {
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = defaultCacheTTL
	}
	if cfg.FailTTL <= 0 {
		cfg.FailTTL = defaultFailTTL
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = defaultProbeTimeout
	}
	if cfg.WatchInterval <= 0 {
		cfg.WatchInterval = defaultWatchInterval
	}
	cfg.Providers = ProbeProviders(cfg.Providers)
	if cfg.GeoServices == nil {
		cfg.GeoServices = defaultGeoServices
	}
	cfg.GeoServices = slices.Clone(cfg.GeoServices)
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	p := &Prober{
		cfg:         cfg,
		db:          db,
		log:         cfg.Logger,
		routeFn:     RouteFor,
		physicalFn:  PhysicalInterface,
		fingerprint: interfaceFingerprint,
		now:         time.Now,
		cache:       make(map[key]entry),
		inflight:    make(map[key]*call),
		geoCache:    make(map[netip.Addr]geoEntry),
	}
	p.probeFn = p.httpProbe
	p.geoFn = p.geoOpinions
	p.SetPrefer(cfg.Prefer)
	return p
}

// SetPrefer changes how the country is chosen when sources disagree
// (PreferLocation, PreferProvider or PreferDB; anything else means
// PreferLocation). Cached answers are dropped when it changes.
func (p *Prober) SetPrefer(mode string) {
	if mode != PreferProvider && mode != PreferDB {
		mode = PreferLocation
	}
	if old := p.prefer.Swap(&mode); old != nil && *old != mode {
		p.Invalidate()
	}
}

func (p *Prober) preferMode() string { return *p.prefer.Load() }

// Visible returns what a server at dst sees when we connect to it: the
// interface the routing table picks for dst, plus that interface's public IP
// and country. For an IPv6 destination whose IPv6 probe fails, the IPv4
// identity of the same interface is returned instead (Family is 4 then).
func (p *Prober) Visible(ctx context.Context, dst netip.Addr) (Info, error) {
	if !dst.IsValid() {
		return Info{}, errors.New("egress: invalid destination address")
	}
	iface, local, err := p.routeFn(dst)
	if err != nil {
		return Info{}, err
	}
	fam := familyOf(dst)
	info, err := p.lookup(ctx, ifaceKey(iface, fam), false)
	if err == nil {
		info.LocalIP = local // the source address the kernel picked for dst
		return info, nil
	}
	if fam != 6 || ctx.Err() != nil {
		return Info{}, err
	}
	info, err4 := p.lookup(ctx, ifaceKey(iface, 4), false)
	if err4 != nil {
		return Info{}, fmt.Errorf("%w; IPv4 fallback: %w", err, err4)
	}
	return info, nil
}

// Interface returns what servers see for traffic leaving through iface with
// the given address family (4 or 6), probing it if not cached. For family 6 it
// falls back to IPv4 like Visible does.
func (p *Prober) Interface(ctx context.Context, iface string, family int) (Info, error) {
	if family != 4 && family != 6 {
		return Info{}, fmt.Errorf("egress: invalid family %d", family)
	}
	info, err := p.lookup(ctx, ifaceKey(iface, family), false)
	if err == nil || family == 4 || ctx.Err() != nil {
		return info, err
	}
	info, err4 := p.lookup(ctx, ifaceKey(iface, 4), false)
	if err4 != nil {
		return Info{}, fmt.Errorf("%w; IPv4 fallback: %w", err, err4)
	}
	return info, nil
}

// Source returns the public IPv4 identity of the physical (non-tunnel)
// interface, i.e. where we really are.
func (p *Prober) Source(ctx context.Context) (Info, error) {
	iface, err := p.sourceInterface()
	if err != nil {
		return Info{}, err
	}
	return p.lookup(ctx, ifaceKey(iface, 4), false)
}

// Proxy returns what servers see for traffic that a local proxy (a VPN app
// in "system proxy" mode) relays, by asking the echo services through it.
// proxyURL is "http://127.0.0.1:10809" or "socks5://127.0.0.1:10808".
func (p *Prober) Proxy(ctx context.Context, proxyURL string) (Info, error) {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "socks5") {
		return Info{}, fmt.Errorf("egress: invalid proxy %q", proxyURL)
	}
	return p.lookup(ctx, key{iface: "proxy " + u.Host, proxy: proxyURL}, false)
}

// SourceCached returns the cached result of Source, if a fresh successful one
// exists. It never probes.
func (p *Prober) SourceCached() (Info, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srcIface == "" {
		return Info{}, false
	}
	e, ok := p.cache[ifaceKey(p.srcIface, 4)]
	if !ok || e.err != nil || !p.now().Before(e.expires) {
		return Info{}, false
	}
	return e.info, true
}

// Snapshot returns all fresh successful cache entries, ordered by interface
// and family.
func (p *Prober) Snapshot() []Info {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	var out []Info
	for _, e := range p.cache {
		if e.err == nil && now.Before(e.expires) {
			out = append(out, e.info)
		}
	}
	slices.SortFunc(out, func(a, b Info) int {
		return cmp.Or(cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.Family, b.Family))
	})
	return out
}

// Invalidate drops every cached result. Probes already in flight still answer
// their current callers, but their results are not cached and new callers do
// not join them.
func (p *Prober) Invalidate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	clear(p.cache)
	clear(p.inflight)
	p.gen++
}

// Run watches the network until ctx is done. When the set of interfaces, their
// flags or addresses change, it invalidates the cache and re-probes Source in
// the background. It also refreshes Source shortly before each cached result
// expires, so SourceCached stays fresh.
func (p *Prober) Run(ctx context.Context) {
	var wg sync.WaitGroup
	stopRefresh := func() {}
	defer func() {
		stopRefresh()
		wg.Wait()
	}()
	// refresh replaces any previous background refresh with a new one.
	refresh := func() {
		stopRefresh()
		rctx, cancel := context.WithCancel(ctx)
		stopRefresh = cancel
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.refreshSource(rctx)
		}()
	}

	last, _ := p.fingerprint()
	refresh()

	every := p.cfg.CacheTTL - p.cfg.CacheTTL/10
	watch := time.NewTicker(p.cfg.WatchInterval)
	defer watch.Stop()
	periodic := time.NewTicker(every)
	defer periodic.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-watch.C:
			fp, err := p.fingerprint()
			if err != nil || fp == last {
				continue
			}
			known := last != ""
			last = fp
			if !known {
				continue
			}
			p.Invalidate()
			p.log.Info("network change detected")
			refresh()
			periodic.Reset(every)
		case <-periodic.C:
			refresh()
		}
	}
}

func (p *Prober) refreshSource(ctx context.Context) {
	iface, err := p.sourceInterface()
	if err != nil {
		p.log.Warn("egress: cannot determine physical interface", "err", err)
		return
	}
	_, _ = p.lookup(ctx, ifaceKey(iface, 4), true) // the result lands in the cache
}

func (p *Prober) sourceInterface() (string, error) {
	iface, err := p.physicalFn(p.cfg.SourceInterface)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.srcIface = iface
	p.mu.Unlock()
	return iface, nil
}

type freshProbesKey struct{}

// WithFreshProbes skips completed cache entries while still sharing probes
// in flight. Invalidate first if even in-flight probes are too old.
func WithFreshProbes(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshProbesKey{}, true)
}

// lookup returns the cached result for k or joins/starts a shared probe.
// force skips the cache (but still shares an in-flight probe).
func (p *Prober) lookup(ctx context.Context, k key, force bool) (Info, error) {
	p.mu.Lock()
	if !force && ctx.Value(freshProbesKey{}) == nil {
		if e, ok := p.cache[k]; ok && p.now().Before(e.expires) {
			p.mu.Unlock()
			return e.info, e.err
		}
	}
	c, ok := p.inflight[k]
	if !ok {
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return Info{}, err
		}
		pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		c = &call{done: make(chan struct{}), gen: p.gen, cancel: cancel}
		p.inflight[k] = c
		go p.runCall(pctx, k, c)
	}
	c.waiters++
	p.mu.Unlock()

	select {
	case <-c.done:
		return c.info, c.err
	case <-ctx.Done():
		p.mu.Lock()
		c.waiters--
		if c.waiters == 0 {
			c.cancel()
			if p.inflight[k] == c {
				delete(p.inflight, k)
			}
		}
		p.mu.Unlock()
		return Info{}, ctx.Err()
	}
}

func (p *Prober) runCall(ctx context.Context, k key, c *call) {
	defer c.cancel()
	info, err := p.probe(ctx, k)

	p.mu.Lock()
	if p.inflight[k] == c {
		delete(p.inflight, k)
	}
	// A probe abandoned by all its callers fails with a context error; that
	// says nothing about the network, so it is not cached.
	if c.gen == p.gen && (err == nil || ctx.Err() == nil) {
		p.store(k, info, err)
	}
	c.info, c.err = info, err
	p.mu.Unlock()
	close(c.done)
}

// store caches a result; p.mu must be held. A failure never replaces a
// still-fresh success (that only happens on forced refreshes).
func (p *Prober) store(k key, info Info, err error) {
	now := p.now()
	if err == nil {
		p.cache[k] = entry{info: info, expires: now.Add(p.cfg.CacheTTL)}
		return
	}
	if e, ok := p.cache[k]; ok && e.err == nil && now.Before(e.expires) {
		return
	}
	p.cache[k] = entry{err: err, expires: now.Add(p.cfg.FailTTL)}
}

// probe runs probeFn for k and resolves the country of the answer.
func (p *Prober) probe(ctx context.Context, k key) (Info, error) {
	start := time.Now()
	e, err := p.probeFn(ctx, k)
	if err != nil {
		p.log.Debug("egress probe failed", "path", k.String(), "err", err)
		return Info{}, err
	}
	info := Info{
		Interface: k.iface,
		Family:    k.family,
		PublicIP:  e.IP,
		Provider:  e.Provider,
		Colo:      e.Colo,
		CheckedAt: p.now(),

		ProviderCountry: e.Country,
	}
	if k.proxy != "" {
		info.Family = familyOf(e.IP)
		if u, err := url.Parse(k.proxy); err == nil {
			info.Via = u.Host
		}
	} else {
		info.LocalIP = localAddr(k.iface, k.family)
	}
	if e.Country != "" {
		info.Opinions = append(info.Opinions, Opinion{Source: serviceName(e.Provider), Country: e.Country})
	}
	if p.db != nil {
		if cc, ok := p.db.Country(e.IP); ok && cc != "" {
			info.DBCountry = cc
			info.Opinions = append(info.Opinions, Opinion{Source: "mmdb", Country: cc})
		}
	}
	mode := p.preferMode()
	if mode == PreferLocation && p.isPhysical(k) {
		// A datacenter locates servers, not home connections: residential
		// ISPs often reach Cloudflare abroad (Russia via Stockholm), and
		// asking more services would hand them the real address.
		mode = PreferProvider
	}
	if located := coloCountry(e.Colo); located != "" {
		info.Opinions = append(info.Opinions, Opinion{Source: "colo", Country: located, Detail: e.Colo})
		if mode == PreferLocation && !confirms(info.Opinions, located) {
			info.Opinions = append(info.Opinions, p.cachedGeo(ctx, k, e.IP)...)
		}
	}
	info.Country, info.CountrySource = chooseCountry(mode, info)
	p.log.Debug("egress probe",
		"path", k.String(), "public_ip", e.IP,
		"country", info.Country, "country_source", info.CountrySource, "colo", e.Colo,
		"opinions", fmtOpinions(info.Opinions),
		"provider", e.Provider, "took", time.Since(start).Round(time.Millisecond))
	return info, nil
}

// isPhysical reports whether k leaves through the physical interface, i.e.
// outside any VPN tunnel or proxy.
func (p *Prober) isPhysical(k key) bool {
	if k.proxy != "" {
		return false
	}
	p.mu.Lock()
	phys := p.srcIface
	p.mu.Unlock()
	if phys == "" {
		var err error
		if phys, err = p.sourceInterface(); err != nil {
			return false
		}
	}
	return k.iface == phys
}

// chooseCountry picks the country used for checks and says how.
func chooseCountry(mode string, info Info) (country, source string) {
	if mode == PreferLocation {
		for _, o := range info.Opinions {
			if o.Source == "colo" && confirms(info.Opinions, o.Country) {
				return o.Country, PreferLocation
			}
		}
	}
	order := [][2]string{{info.ProviderCountry, PreferProvider}, {info.DBCountry, PreferDB}}
	if mode == PreferDB {
		order[0], order[1] = order[1], order[0]
	}
	for _, c := range order {
		if c[0] != "" {
			return c[0], c[1]
		}
	}
	return "", ""
}

// confirms reports whether a geolocation source other than the datacenter
// itself places the address in country.
func confirms(ops []Opinion, country string) bool {
	return slices.ContainsFunc(ops, func(o Opinion) bool { return o.Source != "colo" && o.Country == country })
}

// cachedGeo returns the geolocation services' opinions about pub, asking
// them through k unless a recent answer is cached.
func (p *Prober) cachedGeo(ctx context.Context, k key, pub netip.Addr) []Opinion {
	p.mu.Lock()
	if e, ok := p.geoCache[pub]; ok && p.now().Before(e.expires) {
		p.mu.Unlock()
		return e.ops
	}
	p.mu.Unlock()

	gctx, cancel := context.WithTimeout(ctx, min(p.cfg.ProbeTimeout, geoLookupBudget))
	defer cancel()
	ops := p.geoFn(gctx, k, pub)
	if ctx.Err() != nil {
		return ops // abandoned: says nothing about the services
	}
	ttl := geoCacheTTL
	if len(ops) == 0 {
		ttl = geoFailTTL
	}
	p.mu.Lock()
	now := p.now()
	if len(p.geoCache) >= geoCacheMax {
		maps.DeleteFunc(p.geoCache, func(_ netip.Addr, e geoEntry) bool { return !now.Before(e.expires) })
		for ip := range p.geoCache { // still full: drop arbitrary entries
			if len(p.geoCache) < geoCacheMax {
				break
			}
			delete(p.geoCache, ip)
		}
	}
	p.geoCache[pub] = geoEntry{ops: ops, expires: now.Add(ttl)}
	p.mu.Unlock()
	return ops
}

func fmtOpinions(ops []Opinion) string {
	parts := make([]string, len(ops))
	for i, o := range ops {
		parts[i] = o.Source + "=" + o.Country
	}
	return strings.Join(parts, " ")
}

func familyOf(a netip.Addr) int {
	if a.Is4() || a.Is4In6() {
		return 4
	}
	return 6
}
