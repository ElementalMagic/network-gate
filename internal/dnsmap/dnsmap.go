// Package dnsmap remembers which domain names resolved to which IP addresses,
// so packet-level backends can tell that 104.18.32.47 is "chatgpt.com".
// It is fed by DNS sniffers and by netgate's own lookups.
package dnsmap

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	minTTL     = time.Minute
	maxTTL     = 24 * time.Hour
	maxEntries = 200_000
)

type Map struct {
	mu      sync.RWMutex
	byIP    map[netip.Addr]map[string]time.Time // ip → domain → expiry
	byName  map[string]map[netip.Addr]time.Time // domain → ip → expiry
	subs    []func(domain string, ips []netip.Addr)
	now     func() time.Time
	entries int
}

func New() *Map {
	return &Map{
		byIP:   map[netip.Addr]map[string]time.Time{},
		byName: map[string]map[netip.Addr]time.Time{},
		now:    time.Now,
	}
}

// Add records that domain resolved to ips. The TTL is clamped to
// [1m, 24h]: connections often start long after the DNS answer.
func (m *Map) Add(domain string, ips []netip.Addr, ttl time.Duration) {
	domain = normalize(domain)
	if domain == "" || len(ips) == 0 {
		return
	}
	ttl = min(max(ttl, minTTL), maxTTL)
	exp := m.now().Add(ttl)

	m.mu.Lock()
	if m.entries > maxEntries {
		m.gcLocked()
	}
	var fresh []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() {
			continue
		}
		names := m.byIP[ip]
		if names == nil {
			names = map[string]time.Time{}
			m.byIP[ip] = names
		}
		if _, ok := names[domain]; !ok {
			m.entries++
			fresh = append(fresh, ip)
		}
		names[domain] = exp
		addrs := m.byName[domain]
		if addrs == nil {
			addrs = map[netip.Addr]time.Time{}
			m.byName[domain] = addrs
		}
		addrs[ip] = exp
	}
	subs := slices.Clone(m.subs)
	m.mu.Unlock()

	if len(fresh) > 0 {
		for _, fn := range subs {
			fn(domain, fresh)
		}
	}
}

// Hosts returns the unexpired names known for ip, most specific first.
func (m *Map) Hosts(ip netip.Addr) []string {
	ip = ip.Unmap()
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []string
	for name, exp := range m.byIP[ip] {
		if exp.After(now) {
			out = append(out, name)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := strings.Count(b, ".") - strings.Count(a, "."); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return out
}

// IPs returns the unexpired addresses known for exactly this domain.
func (m *Map) IPs(domain string) []netip.Addr {
	domain = normalize(domain)
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []netip.Addr
	for ip, exp := range m.byName[domain] {
		if exp.After(now) {
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// Domains returns every unexpired domain with its addresses.
func (m *Map) Domains() map[string][]netip.Addr {
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string][]netip.Addr, len(m.byName))
	for name, addrs := range m.byName {
		for ip, exp := range addrs {
			if exp.After(now) {
				out[name] = append(out[name], ip)
			}
		}
	}
	return out
}

// Subscribe registers fn to be called (synchronously, outside the lock) with
// addresses that were not previously known for a domain.
func (m *Map) Subscribe(fn func(domain string, ips []netip.Addr)) {
	m.mu.Lock()
	m.subs = append(m.subs, fn)
	m.mu.Unlock()
}

func (m *Map) gcLocked() {
	now := m.now()
	m.entries = 0
	for ip, names := range m.byIP {
		for name, exp := range names {
			if !exp.After(now) {
				delete(names, name)
			}
		}
		if len(names) == 0 {
			delete(m.byIP, ip)
		}
		m.entries += len(names)
	}
	for name, addrs := range m.byName {
		for ip, exp := range addrs {
			if !exp.After(now) {
				delete(addrs, ip)
			}
		}
		if len(addrs) == 0 {
			delete(m.byName, name)
		}
	}
}

func normalize(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}
