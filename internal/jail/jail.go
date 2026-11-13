// Package jail runs a program (and everything it starts) in a macOS sandbox
// whose only way to the network is netgate's proxy. Direct connections, UDP
// and QUIC fail instead of leaking past the country check.
package jail

import (
	"fmt"
	"strings"
)

// Profile returns a Seatbelt (sandbox-exec) profile that denies all outbound
// network traffic except to netgate's proxy port on localhost, Unix sockets
// (needed for DNS via mDNSResponder and local IPC), and the given extra
// localhost ports (or all of localhost when allowLocalhost is set).
func Profile(proxyPort int, allowLocalhost bool, localPorts []int) string {
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n(deny network-outbound)\n")
	b.WriteString("(allow network-outbound (remote unix-socket))\n")
	if allowLocalhost {
		b.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
	} else {
		for _, p := range append([]int{proxyPort}, localPorts...) {
			fmt.Fprintf(&b, "(allow network-outbound (remote ip \"localhost:%d\"))\n", p)
		}
	}
	return b.String()
}

// Env returns base with proxy variables pointing at netgate, so programs
// that honour them work normally inside the jail.
func Env(base []string, proxyPort int) []string {
	httpProxy := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	set := map[string]string{
		"http_proxy": httpProxy, "HTTP_PROXY": httpProxy,
		"https_proxy": httpProxy, "HTTPS_PROXY": httpProxy,
		"all_proxy": fmt.Sprintf("socks5h://127.0.0.1:%d", proxyPort), "ALL_PROXY": fmt.Sprintf("socks5h://127.0.0.1:%d", proxyPort),
		"no_proxy": "localhost,127.0.0.1,::1", "NO_PROXY": "localhost,127.0.0.1,::1",
		"NETGATE_JAIL": "1",
	}
	out := make([]string, 0, len(base)+len(set))
	for _, kv := range base {
		if k, _, _ := strings.Cut(kv, "="); set[k] == "" {
			out = append(out, kv)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}
