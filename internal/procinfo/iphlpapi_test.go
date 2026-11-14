package procinfo

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// Rows are laid out by hand from the iphlpapi struct definitions; ports are
// stored network order in the low 16 bits of dwLocalPort with garbage in
// the upper half, as Windows does.

func le32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }

func port(b []byte, p uint16) {
	binary.BigEndian.PutUint16(b, p)
	b[2], b[3] = 0xde, 0xad
}

func table(rows ...[]byte) []byte {
	b := make([]byte, 4)
	le32(b, uint32(len(rows)))
	for _, r := range rows {
		b = append(b, r...)
	}
	return b
}

// MIB_TCPROW_OWNER_PID
func tcp4Row(state uint32, local netip.AddrPort, pid uint32) []byte {
	r := make([]byte, 24)
	le32(r[0:], state)
	copy(r[4:8], local.Addr().AsSlice())
	port(r[8:], local.Port())
	copy(r[12:16], []byte{1, 2, 3, 4}) // remote address
	port(r[16:], 443)                  // remote port
	le32(r[20:], pid)
	return r
}

// MIB_TCP6ROW_OWNER_PID
func tcp6Row(state uint32, local netip.AddrPort, pid uint32) []byte {
	r := make([]byte, 56)
	copy(r[0:16], local.Addr().AsSlice())
	le32(r[16:], 3) // dwLocalScopeId
	port(r[20:], local.Port())
	r[24], r[39] = 0x26, 1 // remote address
	le32(r[40:], 0)        // dwRemoteScopeId
	port(r[44:], 443)      // remote port
	le32(r[48:], state)
	le32(r[52:], pid)
	return r
}

// MIB_UDPROW_OWNER_PID
func udp4Row(local netip.AddrPort, pid uint32) []byte {
	r := make([]byte, 12)
	copy(r[0:4], local.Addr().AsSlice())
	port(r[4:], local.Port())
	le32(r[8:], pid)
	return r
}

// MIB_UDP6ROW_OWNER_PID
func udp6Row(local netip.AddrPort, pid uint32) []byte {
	r := make([]byte, 28)
	copy(r[0:16], local.Addr().AsSlice())
	le32(r[16:], 0)
	port(r[20:], local.Port())
	le32(r[24:], pid)
	return r
}

var ap = netip.MustParseAddrPort

func TestParseIphlpTables(t *testing.T) {
	for _, c := range []struct {
		name string
		kind iphlpKind
		data []byte
		want iphlpRow
	}{
		{"tcp4", iphlpTCP4, table(tcp4Row(3, ap("192.168.1.10:51234"), 200)),
			iphlpRow{Addr: ap("192.168.1.10:51234").Addr(), Port: 51234, PID: 200, State: 3, Remote: netip.MustParseAddr("1.2.3.4")}},
		{"tcp6", iphlpTCP6, table(tcp6Row(5, ap("[2001:db8::10]:51235"), 300)),
			iphlpRow{Addr: ap("[2001:db8::10]:1").Addr(), Port: 51235, PID: 300, State: 5, Remote: netip.MustParseAddr("2600::1")}},
		{"udp4", iphlpUDP4, table(udp4Row(ap("0.0.0.0:5353"), 400)),
			iphlpRow{Addr: netip.IPv4Unspecified(), Port: 5353, PID: 400}},
		{"udp6", iphlpUDP6, table(udp6Row(ap("[::]:443"), 500)),
			iphlpRow{Addr: netip.IPv6Unspecified(), Port: 443, PID: 500}},
	} {
		rows, err := parseIphlpTable(c.data, c.kind)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if len(rows) != 1 || rows[0] != c.want {
			t.Errorf("%s: rows = %+v, want %+v", c.name, rows, c.want)
		}
	}
}

func TestParseIphlpTableTruncated(t *testing.T) {
	b := table(udp4Row(ap("0.0.0.0:53"), 1), udp4Row(ap("0.0.0.0:54"), 2))
	if _, err := parseIphlpTable(b[:len(b)-1], iphlpUDP4); err == nil {
		t.Error("truncated table accepted")
	}
	if _, err := parseIphlpTable(nil, iphlpUDP4); err == nil {
		t.Error("empty buffer accepted")
	}
	if rows, err := parseIphlpTable(table(), iphlpTCP6); err != nil || len(rows) != 0 {
		t.Errorf("empty table: %v, %v", rows, err)
	}
}

func TestIphlpOwner(t *testing.T) {
	tcp, _ := parseIphlpTable(table(
		tcp4Row(2, ap("0.0.0.0:8080"), 100),       // listener
		tcp4Row(3, ap("192.168.1.10:51234"), 200), // SYN_SENT
		tcp4Row(11, ap("192.168.1.10:51235"), 0),  // TIME_WAIT has no PID
		tcp4Row(5, ap("192.168.1.10:8080"), 101),  // connection reusing the listener's port
		tcp4Row(5, ap("10.8.0.2:51234"), 201),     // same port, other address
	), iphlpTCP4)
	udp, _ := parseIphlpTable(table(
		udp6Row(ap("[::]:443"), 500),                  // dual-stack wildcard
		udp6Row(ap("[::ffff:192.168.1.10]:444"), 501), // IPv4-mapped
		udp6Row(ap("[2001:db8::10]:445"), 502),
	), iphlpUDP6)

	for _, c := range []struct {
		rows  []iphlpRow
		local string
		pid   uint32
		ok    bool
	}{
		{tcp, "192.168.1.10:51234", 200, true},
		{tcp, "10.8.0.2:51234", 201, true},
		{tcp, "172.16.0.5:8080", 100, true},   // only the wildcard listener matches
		{tcp, "192.168.1.10:8080", 101, true}, // exact connection beats the listener
		{tcp, "192.168.1.10:51235", 0, false},
		{tcp, "192.168.1.11:51234", 0, false},
		{udp, "192.168.1.10:443", 500, true},
		{udp, "[2001:db8::99]:443", 500, true},
		{udp, "192.168.1.10:444", 501, true},
		{udp, "192.168.1.11:444", 0, false},
		{udp, "[2001:db8::10%eth0]:445", 502, true},
	} {
		pid, ok := iphlpOwner(c.rows, ap(c.local))
		if pid != c.pid || ok != c.ok {
			t.Errorf("owner of %s = %d, %v; want %d, %v", c.local, pid, ok, c.pid, c.ok)
		}
	}
}
