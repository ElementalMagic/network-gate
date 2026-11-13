package egress

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindControl pins the socket to ifi with IP_BOUND_IF / IPV6_BOUND_IF, so the
// connection leaves through that interface regardless of the routing table.
func bindControl(ifi *net.Interface, family int) func(network, address string, c syscall.RawConn) error {
	level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if family == 6 {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	index := ifi.Index
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), level, opt, index)
		}); cerr != nil {
			return cerr
		}
		return err
	}
}
