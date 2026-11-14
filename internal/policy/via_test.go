package policy

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"netgate/internal/egress"
	"netgate/internal/eventlog"
)

// TestProxiedFlow: a connection a program makes through a local proxy (a
// VPN app in "system proxy" mode) is matched by the name it asked the proxy
// for and checked against the country of the proxy's exit, not the route.
func TestProxiedFlow(t *testing.T) {
	e, events := newEngine(t, testConfig)
	fp := e.prober.(*fakeProber)
	const via = "http://127.0.0.1:10809"
	fp.via = map[string]egress.Info{via: {Interface: "proxy 127.0.0.1:10809", Via: "127.0.0.1:10809",
		PublicIP: netip.MustParseAddr("179.66.181.119"), Country: "FR", ProviderCountry: "FR"}}
	flow := func(host string) Flow {
		return Flow{Backend: "windivert", Proto: "tcp",
			Src: netip.MustParseAddrPort("127.0.0.1:50000"), Dst: netip.MustParseAddrPort("127.0.0.1:10809"),
			Via: via, Host: host, Port: 443, ProxyProto: "connect"}
	}

	v := e.DecideFlow(context.Background(), flow("chatgpt.com"))
	if v.Allow || v.Rule != "ai" || !strings.Contains(v.Reason, "visible country FR (179.66.181.119 via proxy 127.0.0.1:10809) is not in [NL]") {
		t.Fatalf("chatgpt.com via an FR proxy: %+v", v)
	}
	ev := events.Recent(1)[0]
	if ev.Host != "chatgpt.com" || ev.Proto != "connect" || ev.Interface != "proxy 127.0.0.1:10809" || ev.VisibleCountry != "FR" ||
		ev.Client != "127.0.0.1:50000" || ev.DestIP == "" || ev.Verdict != eventlog.VerdictBlock {
		t.Fatalf("event = %+v", ev)
	}

	// Names the local DNS cannot resolve are still checked (the proxy
	// resolves them), and the route is never consulted.
	if v := e.DecideFlow(context.Background(), flow("sub.v6only.test")); v.Allow || v.Rule != "ai" {
		t.Fatalf("unresolvable watched name: %+v", v)
	}
	if v := e.DecideFlow(context.Background(), flow("unknown.example")); !v.Allow {
		t.Fatalf("name outside the rules: %+v", v)
	}

	fp.via[via] = egress.Info{Interface: "proxy 127.0.0.1:10809", PublicIP: netip.MustParseAddr("179.66.181.119"), Country: "NL"}
	if v := e.DecideFlow(context.Background(), flow("chatgpt.com")); !v.Allow {
		t.Fatalf("chatgpt.com via an NL proxy: %+v", v)
	}
	for _, u := range fp.proxied {
		if u != via {
			t.Fatalf("probed %q", u)
		}
	}

	// The proxy cannot be probed: the country is unknown, so it is blocked.
	f := flow("chatgpt.com")
	f.Via = "socks5://127.0.0.1:10808"
	if v := e.DecideFlow(context.Background(), f); v.Allow || !strings.Contains(v.Reason, "proxy unreachable") {
		t.Fatalf("unreachable proxy: %+v", v)
	}
}
