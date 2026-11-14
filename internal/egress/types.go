// Package egress determines which network interface the OS would use to reach
// a destination, which public IP a remote server sees for that interface, and
// which country that IP belongs to.
package egress

import (
	"log/slog"
	"net/netip"
	"time"
)

// How Info.Country is chosen when geolocation sources disagree (geo.prefer).
const (
	// PreferLocation: the country the exit server physically is in — the
	// country of the Cloudflare datacenter that answered the probe (anycast
	// routes to the nearest one), provided at least one geolocation source
	// also places the IP there. Otherwise as PreferProvider. This is what
	// the VPN provider and most "what is my IP" sites report.
	PreferLocation = "location"
	// PreferProvider: the echo service's opinion (Cloudflare first), i.e.
	// exactly what sites behind Cloudflare (chatgpt.com, claude.ai, …) see.
	PreferProvider = "provider"
	// PreferDB: the offline database.
	PreferDB = "mmdb"
)

// Opinion is one source's idea of where an IP address is.
type Opinion struct {
	// Source: an echo/geolocation service host ("cloudflare.com",
	// "2ip.io", …), "colo" (the Cloudflare datacenter that handled the
	// request) or "mmdb" (the offline database).
	Source  string `json:"source"`
	Country string `json:"country"`
	Detail  string `json:"detail,omitempty"` // e.g. the datacenter code "AMS"
}

// Info describes what a remote host sees when we connect through Interface.
type Info struct {
	Interface     string     `json:"interface"`
	Family        int        `json:"family"` // 4 or 6
	LocalIP       netip.Addr `json:"local_ip"`
	PublicIP      netip.Addr `json:"public_ip"`
	Country       string     `json:"country"`        // upper-case ISO alpha-2, "" if unknown
	CountrySource string     `json:"country_source"` // "location", "provider" or "mmdb": how Country was chosen
	// Geolocation sources disagree, especially for VPN hosting ranges, so
	// every opinion is kept: what the echo service reported (by default
	// Cloudflare, i.e. exactly what sites behind Cloudflare see), what the
	// offline database says, and — when they do not confirm where the
	// server physically is — other geolocation services.
	ProviderCountry string    `json:"provider_country,omitempty"`
	DBCountry       string    `json:"db_country,omitempty"`
	Colo            string    `json:"colo,omitempty"` // Cloudflare datacenter (IATA code) that answered
	Opinions        []Opinion `json:"opinions,omitempty"`
	Provider        string    `json:"provider"` // URL of the echo service that answered
	// Via is set for traffic that leaves through a local proxy (a VPN app
	// in "system proxy" mode): its address, e.g. "127.0.0.1:10809".
	Via       string    `json:"via,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// Config controls probing and caching. Zero values mean "use the default".
type Config struct {
	CacheTTL        time.Duration // successful probe cache lifetime, default 30s
	FailTTL         time.Duration // failed probe cache lifetime, default 10s
	ProbeTimeout    time.Duration // per-provider HTTP timeout, default 5s
	Providers       []string      // echo-service URLs returning JSON; default list if empty
	GeoServices     []string      // geolocation services asked to confirm the server location; default list if nil
	SourceInterface string        // physical interface for the "real" location; "" or "auto" = autodetect
	WatchInterval   time.Duration // interface change polling period, default 2s
	Prefer          string        // PreferLocation (default), PreferProvider or PreferDB
	Logger          *slog.Logger  // nil = slog.Default()
}
