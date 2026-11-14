package egress

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"netgate/internal/geo"
)

// TestCountryLocation: the country of the Cloudflare datacenter that
// answered wins when another source confirms it; the geolocation services
// are asked only when the echo service and the database do not.
func TestCountryLocation(t *testing.T) {
	pub := netip.MustParseAddr("198.51.100.7")
	tests := []struct {
		name      string
		prefer    string
		db        geo.CountryDB
		provider  string
		colo      string
		geo       []Opinion // nil: must not be asked
		want, how string
		wantAsked bool
	}{
		{"VPN server misplaced by Cloudflare", PreferLocation, fakeDB{pub: "FR"}, "FR", "AMS",
			[]Opinion{{Source: "2ip.io", Country: "NL"}, {Source: "ipinfo.io", Country: "RO"}}, "NL", "location", true},
		{"Cloudflare agrees with its datacenter", PreferLocation, fakeDB{pub: "GB"}, "NL", "AMS", nil, "NL", "location", false},
		{"database confirms the datacenter", PreferLocation, fakeDB{pub: "NL"}, "FR", "AMS", nil, "NL", "location", false},
		{"nobody confirms the datacenter", PreferLocation, fakeDB{pub: "RU"}, "RU", "HEL",
			[]Opinion{{Source: "2ip.io", Country: "RU"}}, "RU", "provider", true},
		{"services fail", PreferLocation, nil, "FR", "AMS", []Opinion{}, "FR", "provider", true},
		{"unknown datacenter", PreferLocation, nil, "FR", "QQQ", nil, "FR", "provider", false},
		{"no datacenter", PreferLocation, fakeDB{pub: "NL"}, "FR", "", nil, "FR", "provider", false},
		{"no echo country", PreferLocation, fakeDB{pub: "DE"}, "", "FRA", nil, "DE", "location", false},
		{"prefer provider never asks", PreferProvider, fakeDB{pub: "FR"}, "FR", "AMS", nil, "FR", "provider", false},
		{"prefer mmdb", PreferDB, fakeDB{pub: "GB"}, "FR", "AMS", nil, "GB", "mmdb", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := newFakeProbe()
			fp.country, fp.colo = tt.provider, tt.colo
			p, _ := newTestProber(t, tt.db, fp)
			p.SetPrefer(tt.prefer)
			asked := 0
			p.geoFn = func(_ context.Context, k key, ip netip.Addr) []Opinion {
				asked++
				if tt.geo == nil {
					t.Error("geolocation services asked")
				}
				if ip != pub || k != ifaceKey("test0", 4) {
					t.Errorf("geoFn(%v, %v)", k, ip)
				}
				return tt.geo
			}
			info, err := p.Visible(t.Context(), netip.MustParseAddr("1.1.1.1"))
			if err != nil {
				t.Fatal(err)
			}
			if info.Country != tt.want || info.CountrySource != tt.how {
				t.Fatalf("country = %q/%q, want %q/%q (opinions %v)", info.Country, info.CountrySource, tt.want, tt.how, info.Opinions)
			}
			if (asked > 0) != tt.wantAsked {
				t.Fatalf("geolocation services asked %d times, want asked=%v", asked, tt.wantAsked)
			}
			if info.ProviderCountry != tt.provider || info.Colo != tt.colo {
				t.Fatalf("info = %+v", info)
			}
		})
	}
}

// TestGeoOpinionsCachedPerAddress: another probe of the same public IP
// reuses the services' answers; failures are retried sooner.
func TestGeoOpinionsCachedPerAddress(t *testing.T) {
	fp := newFakeProbe()
	fp.country, fp.colo = "FR", "AMS"
	p, clk := newTestProber(t, nil, fp)
	var answer []Opinion
	asked := 0
	p.geoFn = func(context.Context, key, netip.Addr) []Opinion { asked++; return answer }
	dst := netip.MustParseAddr("1.1.1.1")

	if info, _ := p.Visible(t.Context(), dst); info.Country != "FR" || asked != 1 {
		t.Fatalf("failing services: country %q, asked %d", info.Country, asked)
	}
	clk.Advance(time.Minute + time.Second) // probe cache expired, failure still cached
	p.Visible(t.Context(), dst)
	if asked != 1 {
		t.Fatalf("failure not cached: asked %d", asked)
	}
	clk.Advance(geoFailTTL)
	answer = []Opinion{{Source: "2ip.io", Country: "NL"}}
	if info, _ := p.Visible(t.Context(), dst); info.Country != "NL" || asked != 2 {
		t.Fatalf("after failure TTL: country %q, asked %d", info.Country, asked)
	}
	p.Invalidate() // a network change does not move the address
	clk.Advance(time.Hour)
	if info, _ := p.Visible(t.Context(), dst); info.Country != "NL" || asked != 2 {
		t.Fatalf("cached answer: country %q, asked %d", info.Country, asked)
	}
	clk.Advance(geoCacheTTL)
	p.Visible(t.Context(), dst)
	if asked != 3 {
		t.Fatalf("after cache TTL: asked %d", asked)
	}
}

// TestCountryPhysicalUsesProvider: the datacenter does not locate a home
// connection, and the real address is not sent to more services.
func TestCountryPhysicalUsesProvider(t *testing.T) {
	fp := newFakeProbe()
	fp.country, fp.colo = "RU", "ARN"
	p, _ := newTestProber(t, fakeDB{netip.MustParseAddr("198.51.100.7"): "SE"}, fp)
	info, err := p.Source(t.Context()) // geoFn fails the test if called
	if err != nil {
		t.Fatal(err)
	}
	if info.Country != "RU" || info.CountrySource != "provider" || info.Colo != "ARN" {
		t.Fatalf("Source = %+v", info)
	}
	p.routeFn = func(netip.Addr) (string, netip.Addr, error) { return "phys0", testLocal4, nil }
	if info, _ := p.Visible(t.Context(), netip.MustParseAddr("1.1.1.1")); info.Country != "RU" {
		t.Fatalf("Visible via the physical interface = %+v", info)
	}
}

func TestSetPreferInvalidates(t *testing.T) {
	fp := newFakeProbe()
	fp.country, fp.colo = "FR", "AMS"
	p, _ := newTestProber(t, fakeDB{netip.MustParseAddr("198.51.100.7"): "NL"}, fp)
	dst := netip.MustParseAddr("1.1.1.1")
	if info, _ := p.Visible(t.Context(), dst); info.Country != "NL" {
		t.Fatalf("location: %q", info.Country)
	}
	p.SetPrefer(PreferProvider)
	if info, _ := p.Visible(t.Context(), dst); info.Country != "FR" || fp.count("test0", 4) != 2 {
		t.Fatalf("provider: %q after %d probes", info.Country, fp.count("test0", 4))
	}
	p.SetPrefer(PreferProvider) // unchanged: cache kept
	p.Visible(t.Context(), dst)
	if fp.count("test0", 4) != 2 {
		t.Fatalf("probes = %d", fp.count("test0", 4))
	}
	p.SetPrefer("provider-typo")
	if p.preferMode() != PreferLocation {
		t.Fatalf("unknown mode = %q", p.preferMode())
	}
}

func TestProxyPath(t *testing.T) {
	fp := newFakeProbe()
	fp.colo, fp.country = "AMS", "NL"
	p, _ := newTestProber(t, nil, fp)
	info, err := p.Proxy(t.Context(), "http://127.0.0.1:10809")
	if err != nil {
		t.Fatal(err)
	}
	k := key{iface: "proxy 127.0.0.1:10809", proxy: "http://127.0.0.1:10809"}
	if fp.calls[k] != 1 {
		t.Fatalf("calls = %v", fp.calls)
	}
	if info.Interface != "proxy 127.0.0.1:10809" || info.Via != "127.0.0.1:10809" || info.Family != 4 ||
		info.LocalIP.IsValid() || info.Country != "NL" {
		t.Fatalf("info = %+v", info)
	}
	if _, err := p.Proxy(t.Context(), "ftp://127.0.0.1:1"); err == nil {
		t.Fatal("ftp proxy accepted")
	}
	if snap := p.Snapshot(); len(snap) != 1 || snap[0].Via == "" {
		t.Fatalf("Snapshot = %+v", snap)
	}
}

func TestParseEchoColoAndServices(t *testing.T) {
	ip, cc, colo, err := parseEchoColo([]byte("fl=1\nip=179.66.181.119\ncolo=ams\nloc=FR\n"))
	if err != nil || ip != netip.MustParseAddr("179.66.181.119") || cc != "FR" || colo != "AMS" {
		t.Fatalf("trace = %v %q %q %v", ip, cc, colo, err)
	}
	// 2ip.io: "country" is a name, the code is in "code".
	ip, cc, err = parseEcho([]byte(`{"ip":"179.66.181.119","city":"Amsterdam","country":"Netherlands","code":"NL","asn":{"id":25198}}`))
	if err != nil || cc != "NL" || ip != netip.MustParseAddr("179.66.181.119") {
		t.Fatalf("2ip.io = %v %q %v", ip, cc, err)
	}
	for in, want := range map[string]string{
		"https://api.2ip.io/":                      "2ip.io",
		"https://www.cloudflare.com/cdn-cgi/trace": "cloudflare.com",
		"https://ipinfo.io/json":                   "ipinfo.io",
		"https://api64.ipify.org?format=json":      "ipify.org",
	} {
		if got := serviceName(in); got != want {
			t.Errorf("serviceName(%q) = %q, want %q", in, got, want)
		}
	}
	for colo, want := range map[string]string{"AMS": "NL", "CDG": "FR", "FRA": "DE", "DME": "RU", "XXX": ""} {
		if got := coloCountry(colo); got != want {
			t.Errorf("coloCountry(%q) = %q, want %q", colo, got, want)
		}
	}
}

// TestHTTPProbeViaProxy runs the real probe through a local HTTP proxy.
func TestHTTPProbeViaProxy(t *testing.T) {
	var gotURL string
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURL = r.URL.String() // absolute-form: the request was proxied
		fmt.Fprint(w, "ip=2001:db8::9\ncolo=AMS\nloc=NL\n")
	}))
	defer proxySrv.Close()
	p := New(Config{Providers: []string{"http://echo.invalid/cdn-cgi/trace"}, ProbeTimeout: 2 * time.Second,
		Logger: slog.New(slog.DiscardHandler)}, nil)
	e, err := p.httpProbe(t.Context(), key{iface: "proxy", proxy: proxySrv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if gotURL != "http://echo.invalid/cdn-cgi/trace" || e.IP != netip.MustParseAddr("2001:db8::9") || e.Colo != "AMS" || e.Country != "NL" {
		t.Fatalf("via proxy: url %q, echo %+v", gotURL, e)
	}
}
