package windivert

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// proxyReq is the destination a program asked a local proxy to connect to.
type proxyReq struct {
	proto string // "connect", "http", "socks5" or "socks4"
	host  string // name or IP literal (no brackets)
	port  uint16
}

// scheme is the proxy URL scheme that speaks the request's protocol, for
// probing the proxy's exit the same way.
func (r proxyReq) scheme() string {
	if strings.HasPrefix(r.proto, "socks") {
		return "socks5"
	}
	return "http"
}

type parseStatus uint8

const (
	parseMore     parseStatus = iota // a request may follow: pass this data on and wait
	parseDone                        // the request is complete
	parseNotProxy                    // not a proxy request netgate understands
)

// maxRequestPrefix bounds how much of a connection is buffered while looking
// for the request: an HTTP request line or a SOCKS handshake is far shorter.
const maxRequestPrefix = 8 << 10

// parseProxyRequest finds the destination in the first bytes a client sent
// to a proxy: an HTTP CONNECT or absolute-URI request line, or a SOCKS5
// (optionally with username/password authentication) or SOCKS4/4a request.
func parseProxyRequest(b []byte) (proxyReq, parseStatus) {
	if len(b) == 0 {
		return proxyReq{}, parseMore
	}
	switch {
	case b[0] == 5:
		return parseSOCKS5(b)
	case b[0] == 4:
		return parseSOCKS4(b)
	case 'A' <= b[0] && b[0] <= 'Z':
		return parseHTTP(b)
	}
	return proxyReq{}, parseNotProxy
}

func parseHTTP(b []byte) (proxyReq, parseStatus) {
	line, _, complete := bytes.Cut(b, []byte("\n"))
	if !complete {
		// Wait for the rest of the request line, as long as it still looks
		// like one ("METHOD target").
		if len(b) > maxRequestPrefix {
			return proxyReq{}, parseNotProxy
		}
		if sp := bytes.IndexByte(b, ' '); sp > 0 && !isToken(b[:sp]) || sp < 0 && !isToken(b) {
			return proxyReq{}, parseNotProxy
		}
		return proxyReq{}, parseMore
	}
	f := strings.Fields(strings.TrimSuffix(string(line), "\r"))
	if len(f) != 3 || !isToken([]byte(f[0])) || !strings.HasPrefix(f[2], "HTTP/") {
		return proxyReq{}, parseNotProxy
	}
	method, target := f[0], f[1]
	if method == "CONNECT" {
		host, port, ok := splitHostPort(target, 0)
		if !ok {
			return proxyReq{}, parseNotProxy
		}
		return proxyReq{proto: "connect", host: host, port: port}, parseDone
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return proxyReq{}, parseNotProxy // origin-form: a request to the proxy itself
	}
	def := uint16(80)
	if u.Scheme == "https" {
		def = 443
	}
	host, port, ok := splitHostPort(u.Host, def)
	if !ok {
		return proxyReq{}, parseNotProxy
	}
	return proxyReq{proto: "http", host: host, port: port}, parseDone
}

// parseSOCKS5 skips the greeting (and the username/password exchange if the
// client offered it) and reads the CONNECT request (RFC 1928, RFC 1929).
func parseSOCKS5(b []byte) (proxyReq, parseStatus) {
	if len(b) < 2 {
		return proxyReq{}, parseMore
	}
	n := int(b[1])
	if n == 0 {
		return proxyReq{}, parseNotProxy
	}
	if len(b) < 2+n {
		return proxyReq{}, parseMore
	}
	methods, rest := b[2:2+n], b[2+n:]
	if len(rest) == 0 {
		return proxyReq{}, parseMore
	}
	if rest[0] == 1 && slices.Contains(methods, 2) { // RFC 1929 sub-negotiation
		if len(rest) < 2 {
			return proxyReq{}, parseMore
		}
		ulen := int(rest[1])
		if len(rest) < 2+ulen+1 {
			return proxyReq{}, parseMore
		}
		plen := int(rest[2+ulen])
		if len(rest) < 3+ulen+plen {
			return proxyReq{}, parseMore
		}
		rest = rest[3+ulen+plen:]
		if len(rest) == 0 {
			return proxyReq{}, parseMore
		}
	}
	if rest[0] != 5 {
		return proxyReq{}, parseNotProxy
	}
	if len(rest) < 5 {
		return proxyReq{}, parseMore
	}
	if rest[1] != 1 { // only CONNECT carries a destination netgate can check
		return proxyReq{}, parseNotProxy
	}
	var host string
	var end int
	switch rest[3] {
	case 1:
		end = 4 + 4
		if len(rest) < end+2 {
			return proxyReq{}, parseMore
		}
		host = netip.AddrFrom4([4]byte(rest[4:8])).String()
	case 3:
		l := int(rest[4])
		end = 5 + l
		if len(rest) < end+2 {
			return proxyReq{}, parseMore
		}
		host = string(rest[5:end])
	case 4:
		end = 4 + 16
		if len(rest) < end+2 {
			return proxyReq{}, parseMore
		}
		host = netip.AddrFrom16([16]byte(rest[4:20])).Unmap().String()
	default:
		return proxyReq{}, parseNotProxy
	}
	port := binary.BigEndian.Uint16(rest[end:])
	if host == "" || port == 0 {
		return proxyReq{}, parseNotProxy
	}
	return proxyReq{proto: "socks5", host: host, port: port}, parseDone
}

// parseSOCKS4 reads a SOCKS4 or SOCKS4a CONNECT request.
func parseSOCKS4(b []byte) (proxyReq, parseStatus) {
	if len(b) < 9 {
		return proxyReq{}, parseMore
	}
	if b[1] != 1 {
		return proxyReq{}, parseNotProxy
	}
	port := binary.BigEndian.Uint16(b[2:4])
	ip := netip.AddrFrom4([4]byte(b[4:8]))
	user := bytes.IndexByte(b[8:], 0)
	if user < 0 {
		if len(b) > 8+255 {
			return proxyReq{}, parseNotProxy
		}
		return proxyReq{}, parseMore
	}
	host := ip.String()
	if a := ip.As4(); a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] != 0 { // SOCKS4a: the name follows
		rest := b[8+user+1:]
		end := bytes.IndexByte(rest, 0)
		if end < 0 {
			if len(rest) > 255 {
				return proxyReq{}, parseNotProxy
			}
			return proxyReq{}, parseMore
		}
		host = string(rest[:end])
	}
	if host == "" || port == 0 {
		return proxyReq{}, parseNotProxy
	}
	return proxyReq{proto: "socks4", host: host, port: port}, parseDone
}

// splitHostPort parses "host:port", "[v6]:port" or, when def is not 0, a
// bare host.
func splitHostPort(s string, def uint16) (string, uint16, bool) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		host := strings.Trim(s, "[]")
		if def == 0 || host == "" || strings.ContainsAny(s, "/@") {
			return "", 0, false
		}
		return host, def, true
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 || host == "" {
		return "", 0, false
	}
	return host, uint16(port), true
}

// isToken reports whether b is an HTTP method (RFC 9110 token characters).
func isToken(b []byte) bool {
	if len(b) == 0 || len(b) > 32 {
		return false
	}
	for _, c := range b {
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),/:;<=>?@[\]{}`, c) >= 0 {
			return false
		}
	}
	return true
}
