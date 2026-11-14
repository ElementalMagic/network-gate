package procinfo

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Parsing of the iphlpapi socket tables used by procinfo_windows.go. It is
// kept platform-independent so the byte layouts are unit-tested everywhere.

// iphlpKind selects a table layout: MIB_{TCP,TCP6,UDP,UDP6}TABLE_OWNER_PID.
type iphlpKind int

const (
	iphlpTCP4 iphlpKind = iota // rows: MIB_TCPROW_OWNER_PID, 24 bytes
	iphlpTCP6                  // MIB_TCP6ROW_OWNER_PID, 56 bytes
	iphlpUDP4                  // MIB_UDPROW_OWNER_PID, 12 bytes
	iphlpUDP6                  // MIB_UDP6ROW_OWNER_PID, 28 bytes
)

var iphlpRowSize = [...]int{iphlpTCP4: 24, iphlpTCP6: 56, iphlpUDP4: 12, iphlpUDP6: 28}

// iphlpListen is MIB_TCP_STATE_LISTEN.
const iphlpListen = 2

type iphlpRow struct {
	Addr   netip.Addr // local address
	Port   uint16     // local port
	PID    uint32
	State  uint32     // MIB_TCP_STATE; 0 for UDP
	Remote netip.Addr // TCP only
}

// parseIphlpTable decodes a table filled in by GetExtendedTcpTable or
// GetExtendedUdpTable: a DWORD row count followed by fixed-size rows (all
// 4-byte aligned, so they start at offset 4). DWORDs are little-endian;
// IPv4 addresses are in network byte order, and so is the port in the low
// 16 bits of dwLocalPort (the upper 16 bits are garbage).
func parseIphlpTable(b []byte, kind iphlpKind) ([]iphlpRow, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("procinfo: socket table truncated (%d bytes)", len(b))
	}
	n, size := int(binary.LittleEndian.Uint32(b)), iphlpRowSize[kind]
	if n > (len(b)-4)/size {
		return nil, fmt.Errorf("procinfo: socket table claims %d rows in %d bytes", n, len(b))
	}
	rows := make([]iphlpRow, n)
	for i := range rows {
		r := b[4+i*size : 4+(i+1)*size]
		switch kind {
		case iphlpTCP4: // dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid
			rows[i] = iphlpRow{
				State: binary.LittleEndian.Uint32(r[0:]), Addr: netip.AddrFrom4([4]byte(r[4:8])),
				Port: binary.BigEndian.Uint16(r[8:]), PID: binary.LittleEndian.Uint32(r[20:]),
				Remote: netip.AddrFrom4([4]byte(r[12:16])),
			}
		case iphlpTCP6: // ucLocalAddr[16], dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId, dwRemotePort, dwState, dwOwningPid
			rows[i] = iphlpRow{
				Addr: netip.AddrFrom16([16]byte(r[0:16])), Port: binary.BigEndian.Uint16(r[20:]),
				State: binary.LittleEndian.Uint32(r[48:]), PID: binary.LittleEndian.Uint32(r[52:]),
				Remote: netip.AddrFrom16([16]byte(r[24:40])),
			}
		case iphlpUDP4: // dwLocalAddr, dwLocalPort, dwOwningPid
			rows[i] = iphlpRow{
				Addr: netip.AddrFrom4([4]byte(r[0:4])), Port: binary.BigEndian.Uint16(r[4:]),
				PID: binary.LittleEndian.Uint32(r[8:]),
			}
		case iphlpUDP6: // ucLocalAddr[16], dwLocalScopeId, dwLocalPort, dwOwningPid
			rows[i] = iphlpRow{
				Addr: netip.AddrFrom16([16]byte(r[0:16])), Port: binary.BigEndian.Uint16(r[20:]),
				PID: binary.LittleEndian.Uint32(r[24:]),
			}
		}
	}
	return rows, nil
}

// iphlpOwner picks the PID of the socket bound to local: same port and the
// same address or the unspecified one (IPv4-mapped and dual-stack "::"
// sockets included). Exact address beats wildcard, and a non-listening
// socket beats a listener; rows without a PID (TIME_WAIT) are ignored.
func iphlpOwner(rows []iphlpRow, local netip.AddrPort) (uint32, bool) {
	addr := local.Addr().Unmap().WithZone("")
	best, bestScore := uint32(0), -1
	for _, r := range rows {
		if r.Port != local.Port() || r.PID == 0 {
			continue
		}
		score := 0
		switch a := r.Addr.Unmap(); {
		case a == addr:
			score = 2
		case a.IsUnspecified():
		default:
			continue
		}
		if r.State != iphlpListen {
			score++
		}
		if score > bestScore {
			best, bestScore = r.PID, score
		}
	}
	return best, bestScore >= 0
}
