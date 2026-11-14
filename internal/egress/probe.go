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
)

const (
	userAgent   = "netgate/0.1"
	maxBodySize = 64 << 10
)

// httpProbe asks the echo services, in order, which address they see for a
// connection leaving through iface over the given IP family.
func (p *Prober) httpProbe(ctx context.Context, iface string, family int) (netip.Addr, string, string, error) {
	client, err := boundClient(iface, family)
	if err != nil {
		return netip.Addr{}, "", "", err
	}
	var errs []string
	for _, u := range p.cfg.Providers {
		pub, cc, err := p.ask(ctx, client, u, family)
		if err == nil {
			return pub, cc, u, nil
		}
		if ctx.Err() != nil {
			return netip.Addr{}, "", "", ctx.Err()
		}
		p.log.Debug("egress provider failed", "iface", iface, "family", family, "provider", u, "err", err)
		errs = append(errs, fmt.Sprintf("%s: %v", u, err))
	}
	p.log.Warn("egress: all providers failed", "iface", iface, "family", family)
	return netip.Addr{}, "", "", fmt.Errorf("egress: no provider answered via %s over IPv%d: %s",
		iface, family, strings.Join(errs, "; "))
}

func (p *Prober) ask(ctx context.Context, client *http.Client, rawURL string, family int) (netip.Addr, string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.ProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return netip.Addr{}, "", err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err // the URL is already part of the caller's message
		}
		return netip.Addr{}, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return netip.Addr{}, "", fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return netip.Addr{}, "", err
	}
	ip, cc, err := parseEcho(body)
	if err != nil {
		return netip.Addr{}, "", err
	}
	if familyOf(ip) != family {
		return netip.Addr{}, "", fmt.Errorf("reported %s, which is not an IPv%d address", ip, family)
	}
	return ip, cc, nil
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

var (
	ipKeys      = []string{"ip", "query", "ip_addr"}
	countryKeys = []string{"country_iso", "country_code", "countryCode", "country"}
)

// parseEcho extracts the caller's public IP and, if present, its ISO country
// code from an echo-service response: either a JSON object or a plain-text
// body consisting of just the IP.
func parseEcho(body []byte) (ip netip.Addr, country string, err error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return netip.Addr{}, "", errors.New("empty response")
	}
	if body[0] != '{' && bytes.Contains(body, []byte("ip=")) {
		return parseTrace(body)
	}
	if body[0] != '{' {
		ip, err := netip.ParseAddr(string(body))
		if err != nil {
			return netip.Addr{}, "", fmt.Errorf("unrecognized response %q", truncate(body, 64))
		}
		return ip.Unmap(), "", nil
	}

	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return netip.Addr{}, "", fmt.Errorf("invalid JSON: %w", err)
	}
	if ok, isBool := m["success"].(bool); isBool && !ok {
		msg, _ := m["message"].(string)
		return netip.Addr{}, "", fmt.Errorf("provider reported failure: %q", msg)
	}
	for _, k := range ipKeys {
		s, ok := m[k].(string)
		if !ok {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return netip.Addr{}, "", fmt.Errorf("invalid IP %q in %q", s, k)
		}
		ip = a.Unmap()
		break
	}
	if !ip.IsValid() {
		return netip.Addr{}, "", errors.New("no IP address in response")
	}
	for _, k := range countryKeys {
		if s, ok := m[k].(string); ok {
			if cc := strings.ToUpper(strings.TrimSpace(s)); isCountryCode(cc) {
				return ip, cc, nil
			}
		}
	}
	return ip, "", nil
}

// parseTrace reads Cloudflare's /cdn-cgi/trace "key=value" lines:
// ip=187.13.74.130 and loc=NL (XX means unknown, T1 means Tor).
func parseTrace(body []byte) (ip netip.Addr, country string, err error) {
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return netip.Addr{}, "", fmt.Errorf("invalid IP %q in trace", v)
			}
			ip = a.Unmap()
		case "loc":
			if cc := strings.ToUpper(v); isCountryCode(cc) {
				country = cc
			}
		}
	}
	if !ip.IsValid() {
		return netip.Addr{}, "", errors.New("no IP address in trace response")
	}
	return ip, country, nil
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
