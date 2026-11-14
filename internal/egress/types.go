// Package egress determines which network interface the OS would use to reach
// a destination, which public IP a remote server sees for that interface, and
// which country that IP belongs to.
package egress

import (
	"log/slog"
	"net/netip"
	"time"
)

// Info describes what a remote host sees when we connect through Interface.
type Info struct {
	Interface     string     `json:"interface"`
	Family        int        `json:"family"` // 4 or 6
	LocalIP       netip.Addr `json:"local_ip"`
	PublicIP      netip.Addr `json:"public_ip"`
	Country       string     `json:"country"`        // upper-case ISO alpha-2, "" if unknown
	CountrySource string     `json:"country_source"` // "provider" or "mmdb": which opinion Country is
	// Geolocation sources disagree, especially for VPN hosting ranges, so
	// both opinions are kept: what the echo service reported (by default
	// Cloudflare, i.e. exactly what sites behind Cloudflare see) and what
	// the offline database says.
	ProviderCountry string    `json:"provider_country,omitempty"`
	DBCountry       string    `json:"db_country,omitempty"`
	Provider        string    `json:"provider"` // URL of the echo service that answered
	CheckedAt       time.Time `json:"checked_at"`
}

// Config controls probing and caching. Zero values mean "use the default".
type Config struct {
	CacheTTL        time.Duration // successful probe cache lifetime, default 30s
	FailTTL         time.Duration // failed probe cache lifetime, default 10s
	ProbeTimeout    time.Duration // per-provider HTTP timeout, default 5s
	Providers       []string      // echo-service URLs returning JSON; default list if empty
	SourceInterface string        // physical interface for the "real" location; "" or "auto" = autodetect
	WatchInterval   time.Duration // interface change polling period, default 2s
	PreferDB        bool          // take the offline database's country over the echo service's
	Logger          *slog.Logger  // nil = slog.Default()
}
