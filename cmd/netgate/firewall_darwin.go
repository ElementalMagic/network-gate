package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"netgate/internal/backend"
	"netgate/internal/pfgate"
	"netgate/internal/redirect"
)

// newFirewall returns pf and, unless turned off, the relay that pf hands
// user TCP of rules limited to apps to (pf alone cannot tell programs apart).
func newFirewall(a *app) ([]backend.Backend, func(), error) {
	opts := pfgate.Options{Engine: a.engine, Logger: a.log}
	var out []backend.Backend
	if !a.cfg.Firewall.DisableAppRedirect {
		rb, err := newRelay(a)
		if err != nil {
			a.log.Warn("rules limited to apps: the relay could not start, such rules apply only to proxied and jailed programs", "err", err)
		} else {
			opts.Redirect = pfgate.Redirect{Port: rb.port, PortLo: redirect.DefaultPortLo, PortHi: redirect.DefaultPortHi}
			out = append(out, rb)
		}
	}
	b := pfgate.New(opts)
	a.powerFirewall = b.PowerChange
	a.zoneGateChanged = b.TimezoneGateChanged
	a.closeZoneFirewall = b.CloseTimezoneGate
	a.routeFirewall = b.RouteChanged
	return append([]backend.Backend{b}, out...), b.Reload, nil
}

// relayBackend runs the redirect server on 127.0.0.1 and [::1] (same port).
type relayBackend struct {
	srv  *redirect.Server
	lns  []net.Listener
	port uint16
}

// newRelay listens before pf is set up, so pf never redirects to a port
// nobody serves. The port is random to avoid clashing with other programs.
func newRelay(a *app) (*relayBackend, error) {
	var errs []error
	for range 10 {
		v4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		port := v4.Addr().(*net.TCPAddr).Port
		v6, err := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port))
		if err != nil {
			v4.Close()
			errs = append(errs, err)
			continue
		}
		srv := &redirect.Server{Decider: a.engine, Checks: a.checks, Logger: a.log, PortLo: redirect.DefaultPortLo, PortHi: redirect.DefaultPortHi}
		return &relayBackend{srv: srv, lns: []net.Listener{v4, v6}, port: uint16(port)}, nil
	}
	return nil, errors.Join(errs...)
}

func (r *relayBackend) Name() string           { return "redirect" }
func (r *relayBackend) Status() backend.Status { return r.srv.Status() }

func (r *relayBackend) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	errs := make([]error, len(r.lns))
	for i, ln := range r.lns {
		wg.Go(func() { errs[i] = r.srv.Serve(ctx, ln) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// shareWithAdmins lets members of the "admin" group (gid 80) read a file the
// root daemon created, and enter its directory, so `netgate ui` works
// without sudo.
func shareWithAdmins(path string) {
	if os.Geteuid() == 0 {
		dir := filepath.Dir(path)
		_ = os.Chown(dir, -1, 80)
		_ = os.Chmod(dir, 0o750)
		_ = os.Chown(path, -1, 80)
		_ = os.Chmod(path, 0o640)
	}
}
