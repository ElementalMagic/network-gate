package egress

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"netgate/internal/geo"
)

const (
	defaultCacheTTL      = 30 * time.Second
	defaultFailTTL       = 10 * time.Second
	defaultProbeTimeout  = 5 * time.Second
	defaultWatchInterval = 2 * time.Second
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

// Prober finds out which public IP and country a remote server sees for each
// network interface, and caches the answers. It is safe for concurrent use.
type Prober struct {
	cfg Config
	db  geo.CountryDB
	log *slog.Logger

	// Seams replaced in tests.
	probeFn     func(ctx context.Context, iface string, family int) (pub netip.Addr, country, provider string, err error)
	routeFn     func(dst netip.Addr) (string, netip.Addr, error)
	physicalFn  func(preferred string) (string, error)
	fingerprint func() (string, error)
	now         func() time.Time

	mu       sync.Mutex
	cache    map[key]entry
	inflight map[key]*call
	gen      uint64 // bumped by Invalidate; probes started before that are not cached
	srcIface string // physical interface last resolved for Source
}

type key struct {
	iface  string
	family int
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
	if len(cfg.Providers) == 0 {
		cfg.Providers = defaultProviders
	}
	cfg.Providers = slices.Clone(cfg.Providers)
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
	}
	p.probeFn = p.httpProbe
	return p
}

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
	info, err := p.lookup(ctx, key{iface, fam}, false)
	if err == nil {
		info.LocalIP = local // the source address the kernel picked for dst
		return info, nil
	}
	if fam != 6 || ctx.Err() != nil {
		return Info{}, err
	}
	info, err4 := p.lookup(ctx, key{iface, 4}, false)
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
	info, err := p.lookup(ctx, key{iface, family}, false)
	if err == nil || family == 4 || ctx.Err() != nil {
		return info, err
	}
	info, err4 := p.lookup(ctx, key{iface, 4}, false)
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
	return p.lookup(ctx, key{iface, 4}, false)
}

// SourceCached returns the cached result of Source, if a fresh successful one
// exists. It never probes.
func (p *Prober) SourceCached() (Info, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srcIface == "" {
		return Info{}, false
	}
	e, ok := p.cache[key{p.srcIface, 4}]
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
	_, _ = p.lookup(ctx, key{iface, 4}, true) // the result lands in the cache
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

// lookup returns the cached result for k or joins/starts a shared probe.
// force skips the cache (but still shares an in-flight probe).
func (p *Prober) lookup(ctx context.Context, k key, force bool) (Info, error) {
	p.mu.Lock()
	if !force {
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
	pub, provCC, provider, err := p.probeFn(ctx, k.iface, k.family)
	if err != nil {
		p.log.Debug("egress probe failed", "iface", k.iface, "family", k.family, "err", err)
		return Info{}, err
	}
	info := Info{
		Interface: k.iface,
		Family:    k.family,
		LocalIP:   localAddr(k.iface, k.family),
		PublicIP:  pub,
		Provider:  provider,
		CheckedAt: p.now(),

		ProviderCountry: provCC,
	}
	if p.db != nil {
		if cc, ok := p.db.Country(pub); ok && cc != "" {
			info.DBCountry = cc
		}
	}
	first, second := [2]string{info.ProviderCountry, "provider"}, [2]string{info.DBCountry, "mmdb"}
	if p.cfg.PreferDB {
		first, second = second, first
	}
	for _, c := range [][2]string{first, second} {
		if c[0] != "" {
			info.Country, info.CountrySource = c[0], c[1]
			break
		}
	}
	p.log.Debug("egress probe",
		"iface", k.iface, "family", k.family, "public_ip", pub,
		"country", info.Country, "country_source", info.CountrySource,
		"provider", provider, "took", time.Since(start).Round(time.Millisecond))
	return info, nil
}

func familyOf(a netip.Addr) int {
	if a.Is4() || a.Is4In6() {
		return 4
	}
	return 6
}
