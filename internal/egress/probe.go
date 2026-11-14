package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
)

const (
	userAgent   = "netgate/0.1"
	maxBodySize = 64 << 10
)

// echo is an echo service's answer: the caller's public IP and, when the
// service says so, its country and the Cloudflare datacenter that answered.
type echo struct {
	IP       netip.Addr
	Country  string
	Colo     string
	Provider string // the service's URL
}

// httpProbe asks the echo services, in order, which address they see for a
// connection leaving through k (an interface and IP family, or a local proxy).
func (p *Prober) httpProbe(ctx context.Context, k key) (echo, error) {
	client, err := clientFor(k)
	if err != nil {
		return echo{}, err
	}
	var errs []string
	for _, u := range p.cfg.Providers {
		e, err := p.ask(ctx, client, u, k.family)
		if err == nil {
			return e, nil
		}
		if ctx.Err() != nil {
			return echo{}, ctx.Err()
		}
		p.log.Debug("egress provider failed", "path", k.String(), "provider", u, "err", err)
		errs = append(errs, fmt.Sprintf("%s: %v", u, err))
	}
	p.log.Warn("egress: all providers failed", "path", k.String())
	return echo{}, fmt.Errorf("egress: no provider answered via %s: %s", k.String(), strings.Join(errs, "; "))
}

// family 0 accepts an answer of either IP family (used for proxies, whose
// exit family is not ours to choose).
func (p *Prober) ask(ctx context.Context, client *http.Client, rawURL string, family int) (echo, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.ProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return echo{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err // the URL is already part of the caller's message
		}
		return echo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return echo{}, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return echo{}, err
	}
	ip, cc, colo, err := parseEchoColo(body)
	if err != nil {
		return echo{}, err
	}
	if family != 0 && familyOf(ip) != family {
		return echo{}, fmt.Errorf("reported %s, which is not an IPv%d address", ip, family)
	}
	return echo{IP: ip, Country: cc, Colo: colo, Provider: rawURL}, nil
}

// geoOpinions asks the geolocation services, through the same path as k,
// which country they place the caller in. Only answers about pub count: the
// services see the same address as the echo service did.
func (p *Prober) geoOpinions(ctx context.Context, k key, pub netip.Addr) []Opinion {
	if len(p.cfg.GeoServices) == 0 {
		return nil
	}
	client, err := clientFor(k)
	if err != nil {
		return nil
	}
	ops := make([]Opinion, len(p.cfg.GeoServices))
	var wg sync.WaitGroup
	for i, u := range p.cfg.GeoServices {
		wg.Go(func() {
			e, err := p.ask(ctx, client, u, k.family)
			switch {
			case err != nil:
				p.log.Debug("geolocation service failed", "path", k.String(), "service", u, "err", err)
			case e.IP != pub:
				p.log.Debug("geolocation service saw another address", "path", k.String(), "service", u, "ip", e.IP, "want", pub)
			case e.Country != "":
				ops[i] = Opinion{Source: serviceName(u), Country: e.Country}
			}
		})
	}
	wg.Wait()
	out := ops[:0]
	for _, o := range ops {
		if o.Country != "" {
			out = append(out, o)
		}
	}
	return out
}

// clientFor returns an HTTP client whose connections take path k: bound to
// an interface and IP family, or through a local proxy. It bypasses any
// configured proxy and connection reuse.
func clientFor(k key) (*http.Client, error) {
	if k.proxy != "" {
		return proxyClient(k.proxy)
	}
	return boundClient(k.iface, k.family)
}

// proxyClient sends requests through the proxy at proxyURL
// ("http://127.0.0.1:10809" or "socks5://127.0.0.1:10808").
func proxyClient(proxyURL string) (*http.Client, error) {
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "socks5") {
		return nil, fmt.Errorf("egress: invalid proxy %q", proxyURL)
	}
	d := &net.Dialer{}
	return &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyURL(u),
		DialContext:       d.DialContext,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}}, nil
}

// boundClient returns an HTTP client whose connections leave through iface
// over the given family, bypassing any proxy and connection reuse.
func boundClient(iface string, family int) (*http.Client, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("egress: interface %s: %w", iface, err)
	}
	local := bindAddr(ifaceAddrs(ifi), family)
	if !local.IsValid() {
		return nil, fmt.Errorf("egress: interface %s has no usable IPv%d address", iface, family)
	}
	network := "tcp4"
	if family == 6 {
		network = "tcp6"
	}
	d := &net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)),
		Control:   bindControl(ifi, family),
	}
	return &http.Client{Transport: &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}}, nil
}

// serviceName turns a service URL into the short name shown to the user:
// "https://api.2ip.io/" → "2ip.io".
func serviceName(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return rawURL
	}
	h := u.Hostname()
	for _, prefix := range []string{"www.", "api.", "api64."} {
		h = strings.TrimPrefix(h, prefix)
	}
	return h
}

var (
	ipKeys = []string{"ip", "query", "ip_addr"}
	// "code" is 2ip.io's; its "country" is a name.
	countryKeys = []string{"country_iso", "country_code", "countryCode", "country", "code"}
)

// parseEcho extracts the caller's public IP and, if present, its ISO country
// code from an echo-service response: either a JSON object or a plain-text
// body consisting of just the IP.
func parseEcho(body []byte) (ip netip.Addr, country string, err error) {
	ip, country, _, err = parseEchoColo(body)
	return ip, country, err
}

// parseEchoColo is parseEcho that also returns the Cloudflare datacenter of
// a /cdn-cgi/trace answer.
func parseEchoColo(body []byte) (ip netip.Addr, country, colo string, err error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return netip.Addr{}, "", "", errors.New("empty response")
	}
	if body[0] != '{' && bytes.Contains(body, []byte("ip=")) {
		return parseTrace(body)
	}
	if body[0] != '{' {
		ip, err := netip.ParseAddr(string(body))
		if err != nil {
			return netip.Addr{}, "", "", fmt.Errorf("unrecognized response %q", truncate(body, 64))
		}
		return ip.Unmap(), "", "", nil
	}

	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return netip.Addr{}, "", "", fmt.Errorf("invalid JSON: %w", err)
	}
	if ok, isBool := m["success"].(bool); isBool && !ok {
		msg, _ := m["message"].(string)
		return netip.Addr{}, "", "", fmt.Errorf("provider reported failure: %q", msg)
	}
	for _, k := range ipKeys {
		s, ok := m[k].(string)
		if !ok {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return netip.Addr{}, "", "", fmt.Errorf("invalid IP %q in %q", s, k)
		}
		ip = a.Unmap()
		break
	}
	if !ip.IsValid() {
		return netip.Addr{}, "", "", errors.New("no IP address in response")
	}
	for _, k := range countryKeys {
		if s, ok := m[k].(string); ok {
			if cc := strings.ToUpper(strings.TrimSpace(s)); isCountryCode(cc) {
				return ip, cc, "", nil
			}
		}
	}
	return ip, "", "", nil
}

// parseTrace reads Cloudflare's /cdn-cgi/trace "key=value" lines:
// ip=187.13.74.130, loc=NL (XX means unknown, T1 means Tor) and colo=AMS
// (the datacenter that handled the request).
func parseTrace(body []byte) (ip netip.Addr, country, colo string, err error) {
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return netip.Addr{}, "", "", fmt.Errorf("invalid IP %q in trace", v)
			}
			ip = a.Unmap()
		case "loc":
			if cc := strings.ToUpper(v); isCountryCode(cc) {
				country = cc
			}
		case "colo":
			if c := strings.ToUpper(v); len(c) == 3 {
				colo = c
			}
		}
	}
	if !ip.IsValid() {
		return netip.Addr{}, "", "", errors.New("no IP address in trace response")
	}
	return ip, country, colo, nil
}

func isCountryCode(s string) bool {
	return len(s) == 2 && 'A' <= s[0] && s[0] <= 'Z' && 'A' <= s[1] && s[1] <= 'Z' && s != "XX"
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
