package procinfo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Record kinds and layouts from xnu bsd/netinet/in_pcb.h and bsd/sys/socketvar.h
// (exported structures are #pragma pack(4); each record starts 8-byte aligned).
const (
	xsoSocket = 0x001
	xsoInpcb  = 0x010

	inpLport   = 18 // xinpcb_n.inp_lport (network byte order)
	inpVflag   = 44 // xinpcb_n.inp_vflag
	inpLaddr6  = 64 // xinpcb_n.inp_dependladdr (16 bytes)
	inpLaddr4  = 76 // last 4 bytes of in_addr_4in6
	inpMinLen  = 80
	soLastPID  = 68 // xsocket_n.so_last_pid
	soEPID     = 72 // xsocket_n.so_e_pid (process the socket works on behalf of)
	soMinLen   = 76
	inpIPv4    = 0x1
	inpIPv6    = 0x2
	maxAncests = 16
)

// OwnerOf returns the process that owns the local TCP/UDP endpoint.
func OwnerOf(proto string, local netip.AddrPort) (*Process, error) {
	var mib string
	switch proto {
	case "tcp":
		mib = "net.inet.tcp.pcblist_n"
	case "udp":
		mib = "net.inet.udp.pcblist_n"
	default:
		return nil, fmt.Errorf("procinfo: unsupported protocol %q", proto)
	}
	buf, err := unix.SysctlRaw(mib)
	if err != nil {
		return nil, fmt.Errorf("procinfo: %s: %w", mib, err)
	}
	pid, err := findPID(buf, local)
	if err != nil {
		return nil, err
	}
	return ByPID(pid)
}

// findPID walks a pcblist_n dump for the socket bound to local.
func findPID(buf []byte, local netip.AddrPort) (int, error) {
	if len(buf) < 4 {
		return 0, errors.New("procinfo: empty pcb list")
	}
	want := local.Addr().Unmap()
	matched := false
	found := 0
	walkPCB(buf, func(kind uint32, rec []byte) bool {
		switch {
		case kind == xsoInpcb && len(rec) >= inpMinLen:
			matched = false
			if binary.BigEndian.Uint16(rec[inpLport:]) != local.Port() {
				break
			}
			var addr netip.Addr
			if vflag := rec[inpVflag]; vflag&inpIPv4 != 0 && want.Is4() {
				addr = netip.AddrFrom4([4]byte(rec[inpLaddr4 : inpLaddr4+4]))
			} else if vflag&inpIPv6 != 0 && !want.Is4() {
				addr = netip.AddrFrom16([16]byte(rec[inpLaddr6 : inpLaddr6+16]))
			}
			matched = addr.IsValid() && (addr == want || addr.IsUnspecified() || !want.IsValid())
		case kind == xsoSocket && len(rec) >= soMinLen && matched:
			pid := int(int32(binary.NativeEndian.Uint32(rec[soLastPID:])))
			if pid <= 0 {
				pid = int(int32(binary.NativeEndian.Uint32(rec[soEPID:])))
			}
			if pid > 0 {
				found = pid
				return false
			}
			matched = false
		}
		return true
	})
	if found > 0 {
		return found, nil
	}
	return 0, fmt.Errorf("procinfo: no socket owns %s", local)
}

// walkPCB calls fn for every record of a pcblist_n dump: an xinpgen header,
// then for every socket a group of records (xinpcb_n, xsocket_n, buffers,
// stats[, xtcpcb_n]). fn returns false to stop.
func walkPCB(buf []byte, fn func(kind uint32, rec []byte) bool) {
	if len(buf) < 4 {
		return
	}
	off := roundup8(int(binary.NativeEndian.Uint32(buf)))
	for off+8 <= len(buf) {
		n := int(binary.NativeEndian.Uint32(buf[off:]))
		kind := binary.NativeEndian.Uint32(buf[off+4:])
		if n < 8 || off+n > len(buf) {
			return
		}
		if !fn(kind, buf[off:off+n]) {
			return
		}
		off += roundup8(n)
	}
}

// ByPID returns the process with its ancestor chain.
func ByPID(pid int) (*Process, error) {
	ref, ppid, err := refOf(pid)
	if err != nil {
		return nil, err
	}
	p := &Process{Ref: ref}
	for i := 0; i < maxAncests && ppid > 1; i++ {
		a, next, err := refOf(ppid)
		if err != nil {
			break
		}
		p.Ancestors = append(p.Ancestors, a)
		if next == ppid {
			break
		}
		ppid = next
	}
	return p, nil
}

func refOf(pid int) (Ref, int, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return Ref{}, 0, fmt.Errorf("procinfo: pid %d: %w", pid, err)
	}
	if int(kp.Proc.P_pid) != pid {
		return Ref{}, 0, fmt.Errorf("procinfo: pid %d not found", pid)
	}
	r := Ref{PID: pid, Name: cstring(kp.Proc.P_comm[:])}
	if path := execPath(pid); path != "" {
		r.Path = path
		r.Name = filepath.Base(path) // p_comm is truncated to 16 bytes
	}
	return r, int(kp.Eproc.Ppid), nil
}

// execPath reads the executable path from kern.procargs2 (int argc, then the
// NUL-terminated exec path). It needs root for other users' processes.
func execPath(pid int) string {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(buf) < 5 {
		return ""
	}
	return cstring(buf[4:])
}

func cstring(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func roundup8(n int) int { return (n + 7) &^ 7 }
