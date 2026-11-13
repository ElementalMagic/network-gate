//go:build !darwin && !linux && !windows

package egress

import (
	"net"
	"syscall"
)

// bindControl is a no-op here; probes rely on the dialer's LocalAddr binding.
func bindControl(*net.Interface, int) func(network, address string, c syscall.RawConn) error {
	return nil
}
