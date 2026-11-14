package policy

import (
	"net/netip"
	"slices"
	"strings"

	"netgate/internal/procinfo"
	"netgate/internal/rules"
)

// Browsers resolve names over their own DNS-over-HTTPS when the system DNS
// server is a known DoH provider. Those lookups are encrypted, so netgate
// cannot tell that 104.18.32.47 is chatgpt.com and domain rules miss. Blocking
// the browser's connections to DoH/DoT resolvers makes it fall back to the
// system resolver (Chrome, Edge and Firefox do so in their default mode).

var dohMatcher = func() *rules.Matcher {
	m := rules.New()
	for _, e := range []string{
		// Hosts (with subdomains): mozilla.cloudflare-dns.com, chrome.cloudflare-dns.com, …
		"cloudflare-dns.com", "one.one.one.one", "dns.google", "dns.google.com",
		"dns.quad9.net", "doh.opendns.com", "dns.nextdns.io", "dns.adguard-dns.com",
		"doh.cleanbrowsing.org", "doh.dns.sb", "dns.mullvad.net", "freedns.controld.com",
		"common.dot.dns.yandex.net", "dns.yandex.ru",
		// Anycast addresses of the same resolvers.
		"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
		"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
		"9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
		"208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
		"77.88.8.8", "77.88.8.1", "45.90.28.0/24", "45.90.30.0/24",
	} {
		if err := m.Add(e); err != nil {
			panic(err)
		}
	}
	return m
}()

// Browser processes: exact executable names (Windows names without ".exe",
// macOS main executables) and prefixes of macOS helper processes such as
// "Google Chrome Helper", which do the networking.
var (
	browserExact  = []string{"chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "browser", "arc", "chromium", "thorium", "librewolf", "waterfox", "yandex"}
	browserPrefix = []string{"google chrome", "microsoft edge", "brave browser", "opera ", "vivaldi ", "chromium ", "arc ", "yandex "}
)

func isBrowser(p *procinfo.Process) bool {
	if p == nil {
		return false
	}
	n := strings.TrimSuffix(strings.ToLower(p.Name), ".exe")
	return slices.Contains(browserExact, n) ||
		slices.ContainsFunc(browserPrefix, func(pre string) bool { return strings.HasPrefix(n, pre) })
}

func isDoHEndpoint(names []string, ips []netip.Addr, port uint16) bool {
	if port != 443 && port != 853 {
		return false
	}
	return slices.ContainsFunc(names, dohMatcher.MatchHost) || slices.ContainsFunc(ips, dohMatcher.MatchIP)
}
