package egress

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

func TestParseEcho(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		ip      string
		country string
		wantErr bool
	}{
		{
			name: "api.country.is",
			body: `{"ip":"203.0.113.45","country":"DE"}`,
			ip:   "203.0.113.45", country: "DE",
		},
		{
			name: "ipinfo.io",
			body: `{
  "ip": "203.0.113.45",
  "hostname": "host-203-0-113-45.example.net",
  "city": "Frankfurt am Main",
  "region": "Hesse",
  "country": "DE",
  "loc": "50.1155,8.6842",
  "org": "AS64500 Example Carrier GmbH",
  "postal": "60306",
  "timezone": "Europe/Berlin",
  "readme": "https://ipinfo.io/missingauth"
}`,
			ip: "203.0.113.45", country: "DE",
		},
		{
			name: "ifconfig.co",
			body: `{"ip":"203.0.113.45","ip_decimal":3405803821,"country":"Germany","country_iso":"DE","country_eu":true,"region_name":"Hesse","region_code":"HE","city":"Frankfurt am Main","latitude":50.1155,"longitude":8.6842,"time_zone":"Europe/Berlin","asn":"AS64500","asn_org":"Example Carrier GmbH","user_agent":{"product":"netgate","version":"0.1","raw_value":"netgate/0.1"}}`,
			ip:   "203.0.113.45", country: "DE",
		},
		{
			name: "ipwho.is",
			body: `{"ip":"2001:db8:1234::5","success":true,"type":"IPv6","continent":"Europe","continent_code":"EU","country":"Netherlands","country_code":"NL","region":"North Holland","city":"Amsterdam","latitude":52.37,"longitude":4.89,"is_eu":true,"postal":"1012","calling_code":"31","capital":"Amsterdam","borders":"BE,DE","flag":{"emoji":"🇳🇱"},"connection":{"asn":64501,"org":"Example BV"},"timezone":{"id":"Europe/Amsterdam"}}`,
			ip:   "2001:db8:1234::5", country: "NL",
		},
		{
			name:    "ipwho.is failure",
			body:    `{"ip":"203.0.113.45","success":false,"message":"You've hit the monthly limit"}`,
			wantErr: true,
		},
		{
			name: "cloudflare trace",
			body: "fl=123f45\nh=www.cloudflare.com\nip=187.13.74.130\nts=1763040000.1\nvisit_scheme=https\nuag=netgate/0.1\ncolo=AMS\nsliver=none\nhttp=http/1.1\nloc=NL\ntls=TLSv1.3\nsni=plaintext\nwarp=off\n",
			ip:   "187.13.74.130", country: "NL",
		},
		{
			name: "cloudflare trace unknown location",
			body: "ip=2001:db8::5\nloc=XX\n",
			ip:   "2001:db8::5",
		},
		{
			name: "api64.ipify.org json",
			body: `{"ip":"2001:db8::abcd"}`,
			ip:   "2001:db8::abcd",
		},
		{
			name: "plain text with newline",
			body: "198.51.100.23\n",
			ip:   "198.51.100.23",
		},
		{
			name: "plain text IPv6",
			body: "2001:db8::1",
			ip:   "2001:db8::1",
		},
		{
			name: "ip-api style query and countryCode",
			body: `{"status":"success","country":"France","countryCode":"FR","query":"192.0.2.10"}`,
			ip:   "192.0.2.10", country: "FR",
		},
		{
			name: "ip_addr",
			body: `{"ip_addr":"192.0.2.11","remote_host":"unavailable"}`,
			ip:   "192.0.2.11",
		},
		{
			name: "IPv4-mapped is unmapped",
			body: `{"ip":"::ffff:192.0.2.12"}`,
			ip:   "192.0.2.12",
		},
		{
			name: "lower-case country",
			body: `{"ip":"192.0.2.13","country":"ch"}`,
			ip:   "192.0.2.13", country: "CH",
		},
		{
			name: "three-letter country ignored",
			body: `{"ip":"192.0.2.14","country":"DEU"}`,
			ip:   "192.0.2.14",
		},
		{
			name: "non-letter country ignored",
			body: `{"ip":"192.0.2.15","country_code":"D1"}`,
			ip:   "192.0.2.15",
		},
		{
			name: "nested country object ignored",
			body: `{"ip":"192.0.2.16","country":{"code":"DE"}}`,
			ip:   "192.0.2.16",
		},
		{name: "invalid IP", body: `{"ip":"not-an-ip","country":"DE"}`, wantErr: true},
		{name: "missing IP", body: `{"country":"DE"}`, wantErr: true},
		{name: "empty", body: "  \n", wantErr: true},
		{name: "HTML", body: "<html><body>Too Many Requests</body></html>", wantErr: true},
		{name: "broken JSON", body: `{"ip":"192.0.2.1"`, wantErr: true},
		{name: "JSON array", body: `["192.0.2.1"]`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, cc, err := parseEcho([]byte(tt.body))
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseEcho = %v, %q; want error", ip, cc)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if ip != netip.MustParseAddr(tt.ip) || cc != tt.country {
				t.Fatalf("parseEcho = %v, %q; want %s, %q", ip, cc, tt.ip, tt.country)
			}
		})
	}
}

// TestHTTPProbeLoopback runs the real HTTP probe, bound to the loopback
// interface, against local echo servers.
func TestHTTPProbeLoopback(t *testing.T) {
	lo := loopbackName(t)
	var gotUA, gotAccept string
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer bad.Close()
	wrongFamily := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"2001:db8::1"}`)
	}))
	defer wrongFamily.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA, gotAccept = r.Header.Get("User-Agent"), r.Header.Get("Accept")
		fmt.Fprint(w, `{"ip":"203.0.113.9","country":"se"}`)
	}))
	defer good.Close()

	p := New(Config{
		Providers:    []string{bad.URL, wrongFamily.URL, good.URL},
		ProbeTimeout: 2 * time.Second,
		Logger:       slog.New(slog.DiscardHandler),
	}, nil)
	e, err := p.httpProbe(t.Context(), ifaceKey(lo, 4))
	if err != nil {
		t.Fatal(err)
	}
	if e.IP != netip.MustParseAddr("203.0.113.9") || e.Country != "SE" || e.Provider != good.URL {
		t.Fatalf("httpProbe = %+v", e)
	}
	if gotUA != "netgate/0.1" || gotAccept != "application/json" {
		t.Fatalf("headers: User-Agent %q, Accept %q", gotUA, gotAccept)
	}

	p.cfg.Providers = []string{bad.URL, wrongFamily.URL}
	_, err = p.httpProbe(t.Context(), ifaceKey(lo, 4))
	if err == nil || !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), "not an IPv4") {
		t.Fatalf("all failing: err = %v", err)
	}
}

func TestHTTPProbeRespectsContext(t *testing.T) {
	lo := loopbackName(t)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)

	p := New(Config{Providers: []string{slow.URL, slow.URL}, ProbeTimeout: time.Minute, Logger: slog.New(slog.DiscardHandler)}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := p.httpProbe(ctx, ifaceKey(lo, 4))
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("httpProbe err = %v after %v", err, time.Since(start))
	}
}

func TestHTTPProbeNoAddress(t *testing.T) {
	p := New(Config{Logger: slog.New(slog.DiscardHandler)}, nil)
	if _, err := p.httpProbe(t.Context(), ifaceKey("netgate-missing0", 4)); err == nil {
		t.Fatal("probe of missing interface succeeded")
	}
}

// TestRealNetwork talks to the real echo services. Run with NETGATE_NET_TESTS=1.
func TestRealNetwork(t *testing.T) {
	if os.Getenv("NETGATE_NET_TESTS") == "" {
		t.Skip("set NETGATE_NET_TESTS=1 to run")
	}
	log := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	p := New(Config{Logger: log}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	dst := netip.MustParseAddr("1.1.1.1")
	iface, local, err := RouteFor(dst)
	t.Logf("RouteFor(%v) = %q, %v, %v", dst, iface, local, err)
	phys, err := PhysicalInterface("")
	t.Logf("PhysicalInterface(auto) = %q, %v", phys, err)

	info, err := p.Visible(ctx, dst)
	t.Logf("Visible(%v) = %+v, err=%v", dst, info, err)
	info, err = p.Source(ctx)
	t.Logf("Source() = %+v, err=%v", info, err)
	if px := os.Getenv("NETGATE_TEST_PROXY"); px != "" { // e.g. http://127.0.0.1:10809
		info, err = p.Proxy(ctx, px)
		t.Logf("Proxy(%s) = %+v, err=%v", px, info, err)
	}
	t.Logf("Snapshot() = %+v", p.Snapshot())
}
