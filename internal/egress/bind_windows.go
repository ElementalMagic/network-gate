package egress

import (
	"math/bits"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF (ws2ipdef.h); not in x/sys/windows.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// bindControl pins the socket to ifi with IP_UNICAST_IF / IPV6_UNICAST_IF,
// so the connection leaves through that interface regardless of the
// routing table.
func bindControl(ifi *net.Interface, family int) func(network, address string, c syscall.RawConn) error {
	// IP_UNICAST_IF takes the index in network byte order, IPV6_UNICAST_IF
	// in host order. SetsockoptInt stores a native (little-endian on every
	// Windows architecture) int32, so swap the bytes for IPv4.
	level, opt, value := windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(uint32(ifi.Index)))
	if family == 6 {
		level, opt, value = windows.IPPROTO_IPV6, ipv6UnicastIf, ifi.Index
	}
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), level, opt, value)
		}); cerr != nil {
			return cerr
		}
		return err
	}
}
