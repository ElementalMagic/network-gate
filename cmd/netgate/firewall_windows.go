package main

import (
	"net"
	"strconv"

	"netgate/internal/backend"
	"netgate/internal/localproxy"
	"netgate/internal/windivert"
)

func newFirewall(a *app) ([]backend.Backend, func(), error) {
	return []backend.Backend{windivert.New(windivert.Options{
		Engine: a.engine, Logger: a.log, LocalProxies: localProxies(a),
	})}, func() {}, nil
}

// localProxies returns the local proxies of the system proxy settings: when
// a VPN app runs in "system proxy" mode, browsers send everything to its
// port on 127.0.0.1, and WinDivert reads the destinations from those
// connections. netgate's own proxy checks its connections itself.
func localProxies(a *app) func() []localproxy.Proxy {
	var own uint64
	if _, port, err := net.SplitHostPort(a.cfg.Listen); err == nil {
		own, _ = strconv.ParseUint(port, 10, 16)
	}
	var last []localproxy.Proxy
	var lastErr string
	return func() []localproxy.Proxy {
		list, err := localproxy.System()
		if err != nil {
			if err.Error() != lastErr {
				a.log.Warn("cannot read the system proxy settings; keeping the last ones", "err", err)
			}
			lastErr = err.Error()
			return last // a failed read must not drop (and reset) every proxied connection
		}
		lastErr = ""
		out := list[:0]
		for _, p := range list {
			if uint64(p.Addr.Port()) != own {
				out = append(out, p)
			}
		}
		last = out
		return out
	}
}

func shareWithAdmins(string) {}
