package windivert

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestAddressLayout(t *testing.T) {
	var a Address
	if got := unsafe.Sizeof(a); got != 80 {
		t.Fatalf("sizeof(Address) = %d, want 80 (sizeof WINDIVERT_ADDRESS)", got)
	}
	if got := unsafe.Alignof(a); got != 8 {
		t.Errorf("alignof(Address) = %d, want 8", got)
	}
	for _, f := range []struct {
		name      string
		got, want uintptr
	}{
		{"Timestamp", unsafe.Offsetof(a.Timestamp), 0},
		{"bit-fields", unsafe.Offsetof(a.bits), 8},
		{"Reserved2", unsafe.Offsetof(a.reserved2), 12},
		{"union", unsafe.Offsetof(a.union), 16},
	} {
		if f.got != f.want {
			t.Errorf("offset of %s = %d, want %d", f.name, f.got, f.want)
		}
	}
}

// TestAddressFromC decodes a WINDIVERT_ADDRESS laid out byte by byte the
// way the DLL writes it.
func TestAddressFromC(t *testing.T) {
	var raw [10]uint64 // 80 bytes, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&raw[0])), 80)
	binary.LittleEndian.PutUint64(b[0:], 123456789)
	// Layer=NETWORK_FORWARD(1), Event=0, Outbound, IPv6, TCPChecksum.
	binary.LittleEndian.PutUint32(b[8:], 1|1<<17|1<<20|1<<22)
	binary.LittleEndian.PutUint32(b[16:], 12) // Network.IfIdx
	binary.LittleEndian.PutUint32(b[20:], 3)  // Network.SubIfIdx
	a := (*Address)(unsafe.Pointer(&raw[0]))

	if a.Timestamp != 123456789 || a.Layer() != LayerNetworkForward || a.Event() != 0 {
		t.Errorf("Timestamp/Layer/Event = %d/%d/%d", a.Timestamp, a.Layer(), a.Event())
	}
	if !a.Outbound() || !a.IPv6() || !a.TCPChecksum() {
		t.Error("Outbound, IPv6 and TCPChecksum should be set")
	}
	if a.Sniffed() || a.Loopback() || a.Impostor() || a.IPChecksum() || a.UDPChecksum() {
		t.Error("unexpected flag set")
	}
	if a.IfIdx() != 12 || a.SubIfIdx() != 3 {
		t.Errorf("IfIdx/SubIfIdx = %d/%d, want 12/3", a.IfIdx(), a.SubIfIdx())
	}
}

func TestAddressSetters(t *testing.T) {
	for _, c := range []struct {
		name string
		bit  uint
		set  func(*Address, bool)
		get  func(*Address) bool
	}{
		{"Outbound", 17, (*Address).SetOutbound, (*Address).Outbound},
		{"Loopback", 18, (*Address).SetLoopback, (*Address).Loopback},
		{"Impostor", 19, (*Address).SetImpostor, (*Address).Impostor},
		{"IPv6", 20, (*Address).SetIPv6, (*Address).IPv6},
		{"IPChecksum", 21, (*Address).SetIPChecksum, (*Address).IPChecksum},
		{"TCPChecksum", 22, (*Address).SetTCPChecksum, (*Address).TCPChecksum},
		{"UDPChecksum", 23, (*Address).SetUDPChecksum, (*Address).UDPChecksum},
	} {
		a := Address{bits: 0xff00ffff} // Layer, Event and Reserved1 must survive
		c.set(&a, true)
		if a.bits != 0xff00ffff|1<<c.bit || !c.get(&a) {
			t.Errorf("Set%s(true): bits = %#x", c.name, a.bits)
		}
		c.set(&a, false)
		if a.bits != 0xff00ffff || c.get(&a) {
			t.Errorf("Set%s(false): bits = %#x", c.name, a.bits)
		}
	}
	if a := (Address{bits: 1 << 16}); !a.Sniffed() {
		t.Error("Sniffed is bit 16")
	}
}

func TestAddressInterface(t *testing.T) {
	var a Address
	a.SetInterface(0x01020304, 7)
	want := []byte{4, 3, 2, 1, 7, 0, 0, 0}
	if string(a.union[:8]) != string(want) {
		t.Errorf("union = % x, want % x", a.union[:8], want)
	}
	if a.IfIdx() != 0x01020304 || a.SubIfIdx() != 7 {
		t.Errorf("IfIdx/SubIfIdx = %#x/%d", a.IfIdx(), a.SubIfIdx())
	}
}
