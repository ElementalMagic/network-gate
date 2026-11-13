package main

import (
	"netgate/internal/backend"
	"netgate/internal/windivert"
)

func newFirewall(a *app) (backend.Backend, func(), error) {
	return windivert.New(windivert.Options{Engine: a.engine, Logger: a.log}), func() {}, nil
}

func shareWithAdmins(string) {}
