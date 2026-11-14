package redirect

import (
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// bindControl returns a Dialer.Control that allows reusing ports still in
// TIME_WAIT and pins the socket with IP_BOUND_IF / IPV6_BOUND_IF to the
// interface owning src. Binding the address alone does not choose the
// interface on macOS; without the pin, a VPN core's connection to its server
// (bound to en0 by the app) could be routed into the VPN tunnel itself.
func bindControl(src netip.Addr) func(network, address string, c syscall.RawConn) error {
	index := 0
	if !src.IsLoopback() {
		index = ifaceIndex(src)
	}
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			if err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil || index == 0 {
				return
			}
			level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
			if !src.Is4() {
				level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
			}
			err = unix.SetsockoptInt(int(fd), level, opt, index)
		}); cerr != nil {
			return cerr
		}
		return err
	}
}

var ifCache struct {
	sync.Mutex
	at    time.Time
	index map[netip.Addr]int
}

// ifaceIndex returns the index of the (non-loopback) interface that has
// address a, or 0. The address list is cached for a couple of seconds.
func ifaceIndex(a netip.Addr) int {
	a = a.Unmap().WithZone("")
	c := &ifCache
	c.Lock()
	defer c.Unlock()
	if time.Since(c.at) > 2*time.Second {
		c.index = map[netip.Addr]int{}
		c.at = time.Now()
		ifs, _ := net.Interfaces()
		for _, ifi := range ifs {
			if ifi.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := ifi.Addrs()
			for _, ad := range addrs {
				if ipn, ok := ad.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
						c.index[ip.Unmap()] = ifi.Index
					}
				}
			}
		}
	}
	return c.index[a]
}
