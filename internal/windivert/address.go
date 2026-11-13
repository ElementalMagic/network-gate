package windivert

import "encoding/binary"

// Layer is WINDIVERT_LAYER.
type Layer uint32

const (
	LayerNetwork        Layer = 0 // packets to/from the local machine
	LayerNetworkForward Layer = 1 // packets passing through the local machine
	LayerFlow           Layer = 2 // flow established/deleted events
	LayerSocket         Layer = 3 // socket operation events
	LayerReflect        Layer = 4 // WinDivert handle events
)

// WinDivertOpen flags (WINDIVERT_FLAG_*).
const (
	FlagSniff     uint64 = 0x0001
	FlagDrop      uint64 = 0x0002
	FlagRecvOnly  uint64 = 0x0004
	FlagSendOnly  uint64 = 0x0008
	FlagNoInstall uint64 = 0x0010
	FlagFragments uint64 = 0x0020
)

// Shutdown is WINDIVERT_SHUTDOWN.
type Shutdown uint32

const (
	ShutdownRecv Shutdown = 0x1 // stop queueing new packets; WinDivertRecv drains, then fails with ERROR_NO_DATA
	ShutdownSend Shutdown = 0x2 // stop injecting packets
	ShutdownBoth Shutdown = 0x3
)

// Param is WINDIVERT_PARAM.
type Param uint32

const (
	ParamQueueLength  Param = 0
	ParamQueueTime    Param = 1
	ParamQueueSize    Param = 2
	ParamVersionMajor Param = 3
	ParamVersionMinor Param = 4
)

// MTUMax is WINDIVERT_MTU_MAX, the largest packet WinDivertRecv returns.
const MTUMax = 40 + 0xFFFF

// Address is WINDIVERT_ADDRESS from windivert.h (WinDivert 2.2): the
// metadata of a captured or injected packet. The layout matches the C
// struct exactly (80 bytes, 8-byte aligned), so a pointer to it can be
// passed to the DLL:
//
//	INT64  Timestamp;
//	UINT32 Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1, Impostor:1,
//	       IPv6:1, IPChecksum:1, TCPChecksum:1, UDPChecksum:1, Reserved1:8;
//	UINT32 Reserved2;
//	union { WINDIVERT_DATA_NETWORK Network; ...; UINT8 Reserved3[64]; };
//
// MSVC allocates bit-fields from the least significant bit, so Layer is
// bits 0-7 of the second word. Only the NETWORK-layer union member (IfIdx,
// SubIfIdx) has accessors.
type Address struct {
	Timestamp int64 // capture time, QueryPerformanceCounter clock
	bits      uint32
	reserved2 uint32
	union     [64]byte
}

const (
	bitSniffed = 16 + iota
	bitOutbound
	bitLoopback
	bitImpostor
	bitIPv6
	bitIPChecksum
	bitTCPChecksum
	bitUDPChecksum
)

func (a *Address) Layer() Layer { return Layer(a.bits & 0xff) }
func (a *Address) Event() uint8 { return uint8(a.bits >> 8) }

// Sniffed: the packet was copied rather than diverted.
func (a *Address) Sniffed() bool { return a.bit(bitSniffed) }

// Outbound: leaving the machine. On send it selects the injection direction.
func (a *Address) Outbound() bool { return a.bit(bitOutbound) }

// Loopback: from and to this machine (WinDivert only sees these outbound).
func (a *Address) Loopback() bool { return a.bit(bitLoopback) }

// Impostor: injected by another driver rather than the network or the stack.
func (a *Address) Impostor() bool { return a.bit(bitImpostor) }

func (a *Address) IPv6() bool { return a.bit(bitIPv6) }

// IPChecksum, TCPChecksum and UDPChecksum report that the checksum is valid
// (it may be unset for outbound packets because of checksum offload).
func (a *Address) IPChecksum() bool  { return a.bit(bitIPChecksum) }
func (a *Address) TCPChecksum() bool { return a.bit(bitTCPChecksum) }
func (a *Address) UDPChecksum() bool { return a.bit(bitUDPChecksum) }

func (a *Address) SetOutbound(v bool)    { a.setBit(bitOutbound, v) }
func (a *Address) SetLoopback(v bool)    { a.setBit(bitLoopback, v) }
func (a *Address) SetImpostor(v bool)    { a.setBit(bitImpostor, v) }
func (a *Address) SetIPv6(v bool)        { a.setBit(bitIPv6, v) }
func (a *Address) SetIPChecksum(v bool)  { a.setBit(bitIPChecksum, v) }
func (a *Address) SetTCPChecksum(v bool) { a.setBit(bitTCPChecksum, v) }
func (a *Address) SetUDPChecksum(v bool) { a.setBit(bitUDPChecksum, v) }

// IfIdx is Network.IfIdx: the interface the packet arrived on (inbound) or
// leaves through (outbound). WinDivertSend requires it for inbound packets.
func (a *Address) IfIdx() uint32 { return binary.LittleEndian.Uint32(a.union[0:4]) }

// SubIfIdx is Network.SubIfIdx.
func (a *Address) SubIfIdx() uint32 { return binary.LittleEndian.Uint32(a.union[4:8]) }

// SetInterface sets Network.IfIdx and Network.SubIfIdx.
func (a *Address) SetInterface(ifIdx, subIfIdx uint32) {
	binary.LittleEndian.PutUint32(a.union[0:4], ifIdx)
	binary.LittleEndian.PutUint32(a.union[4:8], subIfIdx)
}

func (a *Address) bit(n uint) bool { return a.bits>>n&1 != 0 }

func (a *Address) setBit(n uint, v bool) {
	if v {
		a.bits |= 1 << n
	} else {
		a.bits &^= 1 << n
	}
}
