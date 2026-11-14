package main

import (
	"strings"

	"golang.org/x/sys/windows/registry"

	"netgate/internal/backend"
	"netgate/internal/windivert"
)

func newFirewall(a *app) ([]backend.Backend, func(), error) {
	warnSystemProxy(a)
	return []backend.Backend{windivert.New(windivert.Options{Engine: a.engine, Logger: a.log})}, func() {}, nil
}

// warnSystemProxy: when a VPN app runs in "system proxy" mode, browsers send
// everything to its local proxy (127.0.0.1:port) and the real destinations
// are hidden inside that connection, so netgate cannot check them.
func warnSystemProxy(a *app) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return
	}
	server, _, _ := k.GetStringValue("ProxyServer")
	if strings.Contains(server, a.cfg.Listen) {
		return // pointing at netgate itself
	}
	a.log.Warn("Windows system proxy is enabled: browsers send their traffic to that proxy, which hides the real destinations from netgate. "+
		"Switch the VPN app to TUN mode (or point the system proxy at netgate)", "proxy", server)
}

func shareWithAdmins(string) {}
