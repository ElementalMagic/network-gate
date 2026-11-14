// Package rules matches destinations (domains, IPs, CIDR ranges) against a list.
//
// Entry syntax:
//
//	example.com      the domain itself and all of its subdomains
//	*.example.com    subdomains only (not example.com itself)
//	203.0.113.7      a single IPv4/IPv6 address
//	203.0.113.0/24   a CIDR range
package rules

import (
	"fmt"
	"net/netip"
	"strings"
)

type Matcher struct {
	withSubs map[string]struct{} // "example.com" → itself + subdomains
	subsOnly map[string]struct{} // "*.example.com" → subdomains only
	prefixes []netip.Prefix
}

func New() *Matcher {
	return &Matcher{withSubs: map[string]struct{}{}, subsOnly: map[string]struct{}{}}
}

// Add parses and adds one entry.
func (m *Matcher) Add(entry string) error {
	e := strings.TrimSpace(entry)
	if e == "" {
		return fmt.Errorf("empty entry")
	}
	if strings.Contains(e, "/") {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %v", entry, err)
		}
		m.prefixes = append(m.prefixes, unmapPrefix(p).Masked())
		return nil
	}
	if ip, err := netip.ParseAddr(strings.Trim(e, "[]")); err == nil {
		ip = ip.Unmap()
		m.prefixes = append(m.prefixes, netip.PrefixFrom(ip, ip.BitLen()))
		return nil
	}
	sub := strings.HasPrefix(e, "*.")
	d := NormalizeHost(strings.TrimPrefix(e, "*."))
	if !validDomain(d) {
		return fmt.Errorf("invalid domain or IP %q", entry)
	}
	if sub {
		m.subsOnly[d] = struct{}{}
	} else {
		m.withSubs[d] = struct{}{}
	}
	return nil
}

// HasPrefixes reports whether any entry is an IP address or range.
func (m *Matcher) HasPrefixes() bool { return len(m.prefixes) > 0 }

// Len reports the number of entries.
func (m *Matcher) Len() int { return len(m.withSubs) + len(m.subsOnly) + len(m.prefixes) }

// MatchHost reports whether a domain name (or an IP literal) matches.
func (m *Matcher) MatchHost(host string) bool {
	h := NormalizeHost(host)
	if ip, err := netip.ParseAddr(h); err == nil {
		return m.MatchIP(ip)
	}
	if _, ok := m.withSubs[h]; ok {
		return true
	}
	for i := strings.IndexByte(h, '.'); i >= 0; i = strings.IndexByte(h, '.') {
		h = h[i+1:]
		if _, ok := m.withSubs[h]; ok {
			return true
		}
		if _, ok := m.subsOnly[h]; ok {
			return true
		}
	}
	return false
}

func (m *Matcher) MatchIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range m.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// NormalizeHost lower-cases, strips brackets and a trailing dot.
func NormalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")), ".")
}

func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// Prefixes returns the IP/CIDR entries.
func (m *Matcher) Prefixes() []netip.Prefix { return append([]netip.Prefix(nil), m.prefixes...) }

// Domains returns domain entries: withSubs ("example.com", matching the domain
// and its subdomains) and subsOnly ("*.example.com", stored without "*.").
func (m *Matcher) Domains() (withSubs, subsOnly []string) {
	for d := range m.withSubs {
		withSubs = append(withSubs, d)
	}
	for d := range m.subsOnly {
		subsOnly = append(subsOnly, d)
	}
	return withSubs, subsOnly
}
