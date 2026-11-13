package procinfo

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
)

func TestMatches(t *testing.T) {
	p := &Process{
		Ref: Ref{PID: 10, Name: "curl", Path: "/usr/bin/curl"},
		Ancestors: []Ref{
			{PID: 9, Name: "zsh", Path: "/bin/zsh"},
			{PID: 8, Name: "Terminal", Path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
		},
	}
	for entry, want := range map[string]bool{
		"curl": true, "CURL": true, "/usr/bin/curl": true, "zsh": true,
		"Terminal": true, "terminal.app": true, "/System/Applications/Utilities/Terminal.app": true,
		"iTerm2": false, "url": false, "/usr/bin": false, "/Applications/Terminal.app": false,
	} {
		if got := p.Matches([]string{entry}); got != want {
			t.Errorf("Matches(%q) = %v, want %v", entry, got, want)
		}
	}
	win := &Process{Ref: Ref{Name: "curl.exe", Path: `C:\Windows\System32\curl.exe`}}
	for _, e := range []string{"curl", "curl.exe", `C:\Windows\System32\curl.exe`} {
		if !win.Matches([]string{e}) {
			t.Errorf("windows Matches(%q) = false", e)
		}
	}
	if (*Process)(nil).Matches([]string{"curl"}) {
		t.Error("nil process must not match")
	}
	if got := p.Chain(); got != "curl ← zsh ← Terminal" {
		t.Errorf("Chain = %q", got)
	}
}

func TestOwnerOfOwnSocket(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("not supported")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local := netip.MustParseAddrPort(c.LocalAddr().String())
	p, err := OwnerOf("tcp", local)
	if err != nil {
		t.Fatal(err)
	}
	if p.PID != os.Getpid() {
		t.Fatalf("OwnerOf(%s) = pid %d (%s), want %d", local, p.PID, p.Name, os.Getpid())
	}
	if p.Path == "" || len(p.Ancestors) == 0 {
		t.Errorf("expected path and ancestors, got %+v", p)
	}
	t.Logf("owner: %s (%s)", p.Chain(), p.Path)
}
