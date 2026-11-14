//go:build !darwin

package procinfo

import (
	"errors"
	"net/netip"
)

var errRedirectUnsupported = errors.New("procinfo: redirected connections exist only on macOS")

// RedirectOrigin is only implemented for macOS, where pf redirects
// connections to netgate.
func RedirectOrigin(client netip.AddrPort) (netip.AddrPort, int, error) {
	return netip.AddrPort{}, 0, errRedirectUnsupported
}
