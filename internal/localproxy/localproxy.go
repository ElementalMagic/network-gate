// Package localproxy finds the local proxies programs are told to use. A VPN
// app in "system proxy" mode (v2rayN, Happ, Hiddify, Clash…) points the
// system proxy settings at its own port on 127.0.0.1, and browsers then send
// every connection there: on the wire netgate sees only loopback traffic to
// that port, and the proxy's own encrypted tunnel to the VPN server.
package localproxy

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Proxy is one local proxy endpoint.
type Proxy struct {
	Addr netip.AddrPort
	Kind string // "http" (HTTP CONNECT) or "socks"
}

func (p Proxy) String() string { return p.Addr.String() + " (" + p.Kind + ")" }

// ParseWinINet extracts the local (loopback) proxies from a WinINet
// ProxyServer value: "127.0.0.1:10809" (one proxy for every protocol),
// "http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808", or
// either form with "http://"-style prefixes. Proxies on other hosts are
// skipped: their traffic leaves this machine and is checked like any other.
func ParseWinINet(server string) []Proxy {
	var out []Proxy
	for part := range strings.FieldsFuncSeq(server, func(r rune) bool { return r == ';' || r == ' ' || r == '\t' }) {
		kind := "http"
		if proto, rest, ok := strings.Cut(part, "="); ok {
			if strings.EqualFold(strings.TrimSpace(proto), "socks") {
				kind = "socks"
			}
			part = rest
		}
		if scheme, rest, ok := strings.Cut(part, "://"); ok {
			if strings.HasPrefix(strings.ToLower(scheme), "socks") {
				kind = "socks"
			}
			part = rest
		}
		part = strings.TrimSuffix(strings.TrimSpace(part), "/")
		for _, a := range loopbackAddrs(part) {
			out = add(out, Proxy{Addr: a, Kind: kind})
		}
	}
	return out
}

// Merge adds the proxies of more to list, skipping addresses already there.
func Merge(list []Proxy, more ...Proxy) []Proxy {
	for _, p := range more {
		list = add(list, p)
	}
	return list
}

func add(list []Proxy, p Proxy) []Proxy {
	if slices.ContainsFunc(list, func(q Proxy) bool { return q.Addr == p.Addr }) {
		return list // the first (HTTP) entry for a mixed port wins
	}
	return append(list, p)
}

// loopbackAddrs parses "host:port" and returns it if host is this machine.
func loopbackAddrs(hostport string) []netip.AddrPort {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return []netip.AddrPort{
			netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port)),
			netip.AddrPortFrom(netip.IPv6Loopback(), uint16(port)),
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return nil
	}
	return []netip.AddrPort{netip.AddrPortFrom(ip.Unmap(), uint16(port))}
}
