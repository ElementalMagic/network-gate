package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"syscall"
)

// SOCKS5 protocol constants (RFC 1928).
const (
	socksVersion = 0x05

	socksMethodNoAuth       = 0x00
	socksMethodNoAcceptable = 0xFF

	socksCmdConnect = 0x01

	socksAtypIPv4   = 0x01
	socksAtypDomain = 0x03
	socksAtypIPv6   = 0x04

	socksRepSucceeded        = 0x00
	socksRepGeneralFailure   = 0x01
	socksRepNotAllowed       = 0x02
	socksRepHostUnreachable  = 0x04
	socksRepConnRefused      = 0x05
	socksRepCmdNotSupported  = 0x07
	socksRepAddrNotSupported = 0x08
)

func (h *session) serveSOCKS5() {
	host, port, err := h.socksHandshake()
	if err != nil {
		h.log.Debug("proxy: SOCKS5 handshake", "err", err)
		return
	}
	d := h.decide("socks5", host, port)
	if !d.Allow {
		h.socksReply(socksRepNotAllowed, nil)
		return
	}
	up, err := h.dial(d.Targets, port)
	if err != nil {
		h.log.Debug("proxy: dial failed", "host", host, "port", port, "err", err)
		h.socksReply(socksDialFailureCode(err), nil)
		return
	}
	defer closeOnCancel(h.ctx, up)()
	if err := h.socksReply(socksRepSucceeded, up.LocalAddr()); err != nil {
		return
	}
	h.tunnel(up)
}

// socksHandshake negotiates the (no-auth) method and reads a CONNECT request,
// returning the requested destination. Error replies are sent here.
func (h *session) socksHandshake() (host string, port uint16, err error) {
	buf := make([]byte, 256)

	// Greeting: VER NMETHODS METHODS...
	if _, err := io.ReadFull(h.br, buf[:2]); err != nil {
		return "", 0, err
	}
	methods := buf[:buf[1]]
	if _, err := io.ReadFull(h.br, methods); err != nil {
		return "", 0, err
	}
	if bytes.IndexByte(methods, socksMethodNoAuth) < 0 {
		h.conn.Write([]byte{socksVersion, socksMethodNoAcceptable})
		return "", 0, errors.New("client does not offer the no-auth method")
	}
	if _, err := h.conn.Write([]byte{socksVersion, socksMethodNoAuth}); err != nil {
		return "", 0, err
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	if _, err := io.ReadFull(h.br, buf[:4]); err != nil {
		return "", 0, err
	}
	if buf[0] != socksVersion {
		return "", 0, fmt.Errorf("bad request version %#x", buf[0])
	}
	cmd, atyp := buf[1], buf[3]
	switch atyp {
	case socksAtypIPv4:
		if _, err := io.ReadFull(h.br, buf[:4]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4([4]byte(buf[:4])).String()
	case socksAtypIPv6:
		if _, err := io.ReadFull(h.br, buf[:16]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16([16]byte(buf[:16])).Unmap().String()
	case socksAtypDomain:
		if _, err := io.ReadFull(h.br, buf[:1]); err != nil {
			return "", 0, err
		}
		name := buf[:buf[0]]
		if _, err := io.ReadFull(h.br, name); err != nil {
			return "", 0, err
		}
		host = string(name)
	default:
		h.socksReply(socksRepAddrNotSupported, nil)
		return "", 0, fmt.Errorf("unsupported address type %#x", atyp)
	}
	if _, err := io.ReadFull(h.br, buf[:2]); err != nil {
		return "", 0, err
	}
	port = binary.BigEndian.Uint16(buf[:2])

	if cmd != socksCmdConnect {
		h.socksReply(socksRepCmdNotSupported, nil)
		return "", 0, fmt.Errorf("unsupported command %#x", cmd)
	}
	if host == "" {
		h.socksReply(socksRepGeneralFailure, nil)
		return "", 0, errors.New("empty domain name")
	}
	return host, port, nil
}

// socksReply sends a reply with the given code; bnd is the bound address
// (nil for failures, reported as 0.0.0.0:0).
func (h *session) socksReply(code byte, bnd net.Addr) error {
	var ap netip.AddrPort
	if ta, ok := bnd.(*net.TCPAddr); ok {
		ap = ta.AddrPort()
	}
	addr := ap.Addr().Unmap()
	if !addr.IsValid() {
		addr = netip.IPv4Unspecified()
	}
	b := []byte{socksVersion, code, 0x00, socksAtypIPv6}
	if addr.Is4() {
		b[3] = socksAtypIPv4
	}
	b = append(b, addr.AsSlice()...)
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	_, err := h.conn.Write(b)
	return err
}

func socksDialFailureCode(err error) byte {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, errConnRefused):
		return socksRepConnRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		errors.Is(err, errHostUnreach), errors.Is(err, errNetUnreach), errors.Is(err, errNoTargets):
		return socksRepHostUnreachable
	default:
		return socksRepGeneralFailure
	}
}
