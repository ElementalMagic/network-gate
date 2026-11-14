package procinfo

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const (
	inpFport  = 16 // xinpcb_n.inp_fport (network byte order)
	inpFaddr6 = 48 // xinpcb_n.inp_dependfaddr (16 bytes)
	inpFaddr4 = 60 // last 4 bytes of in_addr_4in6
	szomb     = 5  // p_stat of a zombie
	firstUID  = 501
)

// ListRunning returns every process with its executable path (complete for
// root, which the netgate service is) and its connections to other hosts.
func ListRunning() ([]Running, error) {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("procinfo: kern.proc.all: %w", err)
	}
	sockets := map[int]int{}
	for _, mib := range []string{"net.inet.tcp.pcblist_n", "net.inet.udp.pcblist_n"} {
		if buf, err := unix.SysctlRaw(mib); err == nil {
			countRemote(buf, sockets)
		}
	}
	out := make([]Running, 0, len(kps))
	for _, kp := range kps {
		pid := int(kp.Proc.P_pid)
		if pid <= 0 || kp.Proc.P_stat == szomb {
			continue
		}
		uid := kp.Eproc.Ucred.Uid
		r := Running{
			PID:     pid,
			PPID:    int(kp.Eproc.Ppid),
			Name:    cstring(kp.Proc.P_comm[:]),
			User:    uid >= firstUID && uid < 1<<31, // regular accounts, not root, _daemons or nobody
			TTY:     kp.Eproc.Tdev != -1,            // NODEV: no controlling terminal
			Sockets: sockets[pid],
		}
		if path := execPath(pid); path != "" {
			r.Path = path
			r.Name = filepath.Base(path)
		}
		out = append(out, r)
	}
	return out, nil
}

// countRemote adds, per PID, the sockets of a pcblist_n dump that are
// connected to another host (not loopback).
func countRemote(buf []byte, counts map[int]int) {
	remote := false
	walkPCB(buf, func(kind uint32, rec []byte) bool {
		switch {
		case kind == xsoInpcb && len(rec) >= inpMinLen:
			remote = false
			if binary.BigEndian.Uint16(rec[inpFport:]) == 0 {
				break
			}
			var a netip.Addr
			if v := rec[inpVflag]; v&inpIPv4 != 0 {
				a = netip.AddrFrom4([4]byte(rec[inpFaddr4 : inpFaddr4+4]))
			} else if v&inpIPv6 != 0 {
				a = netip.AddrFrom16([16]byte(rec[inpFaddr6 : inpFaddr6+16])).Unmap()
			}
			remote = a.IsValid() && !a.IsUnspecified() && !a.IsLoopback()
		case kind == xsoSocket && len(rec) >= soMinLen && remote:
			remote = false
			// The effective owner first: WebKit's network process works on
			// behalf of Safari, nsurlsessiond on behalf of apps.
			pid := int(int32(binary.NativeEndian.Uint32(rec[soEPID:])))
			if pid <= 0 {
				pid = int(int32(binary.NativeEndian.Uint32(rec[soLastPID:])))
			}
			if pid > 0 {
				counts[pid]++
			}
		}
		return true
	})
}
