package main

import (
	"os"

	"netgate/internal/backend"
	"netgate/internal/pfgate"
)

func newFirewall(a *app) (backend.Backend, func(), error) {
	b := pfgate.New(pfgate.Options{Engine: a.engine, Logger: a.log})
	return b, b.Reload, nil
}

// shareWithAdmins lets members of the "admin" group (gid 80) read a file the
// root daemon created, so `netgate ui` works without sudo.
func shareWithAdmins(path string) {
	if os.Geteuid() == 0 {
		_ = os.Chown(path, -1, 80)
		_ = os.Chmod(path, 0o640)
	}
}
