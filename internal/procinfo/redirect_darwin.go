package procinfo

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"golang.org/x/sys/unix"
)

// RedirectOrigin finds the socket of a connection pf redirected to netgate:
// client is the address netgate sees as the peer, which is the local address
// of the app's own socket. pf only rewrote packets, so that socket still
// records the destination the app connected to. It returns that destination
// and the PID owning the socket.
func RedirectOrigin(client netip.AddrPort) (dst netip.AddrPort, pid int, err error) {
	buf, err := unix.SysctlRaw("net.inet.tcp.pcblist_n")
	if err != nil {
		return netip.AddrPort{}, 0, fmt.Errorf("procinfo: net.inet.tcp.pcblist_n: %w", err)
	}
	return redirectOrigin(buf, client)
}

func redirectOrigin(buf []byte, client netip.AddrPort) (netip.AddrPort, int, error) {
	want := client.Addr().Unmap().WithZone("")
	var (
		matched bool
		dst     netip.AddrPort
		pid     int
	)
	walkPCB(buf, func(kind uint32, rec []byte) bool {
		switch {
		case kind == xsoInpcb && len(rec) >= inpMinLen:
			matched = false
			if binary.BigEndian.Uint16(rec[inpLport:]) != client.Port() {
				break
			}
			var local, foreign netip.Addr
			if v := rec[inpVflag]; v&inpIPv4 != 0 && want.Is4() {
				local = netip.AddrFrom4([4]byte(rec[inpLaddr4 : inpLaddr4+4]))
				foreign = netip.AddrFrom4([4]byte(rec[inpFaddr4 : inpFaddr4+4]))
			} else if v&inpIPv6 != 0 {
				local = netip.AddrFrom16([16]byte(rec[inpLaddr6 : inpLaddr6+16])).Unmap()
				foreign = netip.AddrFrom16([16]byte(rec[inpFaddr6 : inpFaddr6+16])).Unmap()
			}
			if local != want {
				break
			}
			fport := binary.BigEndian.Uint16(rec[inpFport:])
			if !foreign.IsValid() || foreign.IsUnspecified() || fport == 0 {
				break // a listener or an unconnected socket on the same port
			}
			matched = true
			dst = netip.AddrPortFrom(foreign, fport)
		case kind == xsoSocket && len(rec) >= soMinLen && matched:
			p := int(int32(binary.NativeEndian.Uint32(rec[soLastPID:])))
			if p <= 0 {
				p = int(int32(binary.NativeEndian.Uint32(rec[soEPID:])))
			}
			if p > 0 {
				pid = p
				return false
			}
			matched = false
		}
		return true
	})
	if pid == 0 {
		return netip.AddrPort{}, 0, fmt.Errorf("procinfo: no connected socket at %s", client)
	}
	return dst, pid, nil
}
