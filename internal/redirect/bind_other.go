//go:build !darwin

package redirect

import (
	"net/netip"
	"syscall"
)

// bindControl: the redirect exists only on macOS; elsewhere the dialer is plain.
func bindControl(netip.Addr) func(network, address string, c syscall.RawConn) error { return nil }
