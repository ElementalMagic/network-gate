package procinfo

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
)

// Without pf the client socket's foreign address is simply the listener, which
// is exactly what RedirectOrigin reads for a redirected connection.
func TestRedirectOrigin(t *testing.T) {
	if runtime.GOOS != "darwin" {
		if _, _, err := RedirectOrigin(netip.MustParseAddrPort("127.0.0.1:1")); err == nil {
			t.Fatal("expected an error off macOS")
		}
		t.Skip("macOS only")
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Logf("%s: %v (skipped)", addr, err)
			continue
		}
		defer ln.Close()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		srv, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()

		// What netgate sees as the peer of the accepted connection.
		client := netip.MustParseAddrPort(srv.RemoteAddr().String())
		dst, pid, err := RedirectOrigin(client)
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		want := netip.MustParseAddrPort(ln.Addr().String())
		if dst != want {
			t.Errorf("%s: dst = %s, want %s", addr, dst, want)
		}
		if pid != os.Getpid() {
			t.Errorf("%s: pid = %d, want %d", addr, pid, os.Getpid())
		}
	}
	if _, _, err := RedirectOrigin(netip.MustParseAddrPort("127.0.0.1:1")); err == nil {
		t.Error("no socket on port 1, expected an error")
	}
}
