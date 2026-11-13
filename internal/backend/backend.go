// Package backend defines what every interception mechanism (proxy, pf,
// WinDivert) exposes to the daemon and the web UI.
package backend

import "context"

type Status struct {
	Name   string         `json:"name"`   // "proxy", "pf", "windivert"
	Active bool           `json:"active"` // currently enforcing
	Error  string         `json:"error,omitempty"`
	Detail map[string]any `json:"detail,omitempty"` // backend-specific, JSON-serialisable
}

type Backend interface {
	Name() string
	// Run enforces until ctx is cancelled, then removes everything it
	// installed in the OS (firewall rules, tables) before returning.
	Run(ctx context.Context) error
	Status() Status
}
