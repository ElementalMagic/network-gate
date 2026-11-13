package egress

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindControl pins the socket to ifi with SO_BINDTODEVICE. Without the
// privilege for that (EPERM) the dialer's LocalAddr binding alone is used.
func bindControl(ifi *net.Interface, _ int) func(network, address string, c syscall.RawConn) error {
	name := ifi.Name
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); cerr != nil {
			return cerr
		}
		if errors.Is(err, unix.EPERM) {
			return nil
		}
		return err
	}
}
