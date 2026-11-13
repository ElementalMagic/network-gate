package proxy

import (
	"io"
	"net"
)

type closeWriter interface{ CloseWrite() error }

// relay copies bytes between a and b in both directions until both are done,
// propagating half-closes where supported, then closes both connections.
func relay(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		pipe(a, b)
	}()
	pipe(b, a)
	<-done
	a.Close()
	b.Close()
}

// pipe copies src to dst. On a clean EOF it half-closes dst so the peer sees
// end of stream while the opposite direction keeps flowing. On any error, or
// when dst cannot be half-closed, it closes both connections, which also
// unblocks the opposite direction.
func pipe(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if cw, ok := dst.(closeWriter); ok && err == nil && cw.CloseWrite() == nil {
		return
	}
	dst.Close()
	src.Close()
}
