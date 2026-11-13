package rules

import (
	"net/netip"
	"testing"
)

func TestMatcher(t *testing.T) {
	m := New()
	for _, e := range []string{"Example.COM", "*.wild.test", "203.0.113.7", "198.51.100.0/24", "2001:db8::/32", "::ffff:192.0.2.0/120"} {
		if err := m.Add(e); err != nil {
			t.Fatalf("Add(%q): %v", e, err)
		}
	}
	hosts := map[string]bool{
		"example.com":        true,
		"www.example.com.":   true,
		"a.b.EXAMPLE.com":    true,
		"notexample.com":     false,
		"example.com.evil":   false,
		"wild.test":          false,
		"x.wild.test":        true,
		"203.0.113.7":        true,
		"[2001:db8::1]":      true,
		"198.51.100.200":     true,
		"198.51.101.1":       false,
		"192.0.2.9":          true,
		"::ffff:203.0.113.7": true,
	}
	for h, want := range hosts {
		if got := m.MatchHost(h); got != want {
			t.Errorf("MatchHost(%q) = %v, want %v", h, got, want)
		}
	}
	if !m.MatchIP(netip.MustParseAddr("::ffff:198.51.100.1")) {
		t.Error("IPv4-mapped address should match IPv4 CIDR")
	}
}

func TestMatcherInvalid(t *testing.T) {
	for _, e := range []string{"", "exa mple.com", "1.2.3.4/33", "a..b", "*."} {
		if err := New().Add(e); err == nil {
			t.Errorf("Add(%q): expected error", e)
		}
	}
}
