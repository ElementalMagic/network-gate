package jail

import (
	"fmt"
	"net"
	"strings"
	"testing"
)

// TestSandbox runs nc inside the real sandbox: the proxy port is reachable,
// other localhost ports and the internet are not.
func TestSandbox(t *testing.T) {
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	otherLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer otherLn.Close()
	for _, ln := range []net.Listener{proxyLn, otherLn} {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port
	otherPort := otherLn.Addr().(*net.TCPAddr).Port

	try := func(allowLocalhost bool, host string, port int) bool {
		t.Helper()
		cmd, err := Command([]string{"/usr/bin/nc", "-z", "-w", "2", host, fmt.Sprint(port)}, proxyPort, allowLocalhost, nil)
		if err != nil {
			t.Fatal(err)
		}
		return cmd.Run() == nil
	}
	if !try(false, "127.0.0.1", proxyPort) {
		t.Error("proxy port must be reachable from the jail")
	}
	if try(false, "127.0.0.1", otherPort) {
		t.Error("other localhost ports must be blocked unless allowed")
	}
	if !try(true, "127.0.0.1", otherPort) {
		t.Error("allow_localhost must open other localhost ports")
	}
	if try(true, "1.1.1.1", 443) {
		t.Error("direct internet connections must be blocked")
	}
}

func TestEnv(t *testing.T) {
	env := strings.Join(Env([]string{"PATH=/bin", "HTTPS_PROXY=http://other:1"}, 8899), "\n")
	if !strings.Contains(env, "HTTPS_PROXY=http://127.0.0.1:8899") || strings.Contains(env, "other:1") || !strings.Contains(env, "PATH=/bin") {
		t.Fatalf("unexpected env:\n%s", env)
	}
}
