package localproxy

import (
	"os"
	"runtime"
	"slices"
	"testing"
)

func TestParseWinINet(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"127.0.0.1:10809", []string{"127.0.0.1:10809 (http)"}},
		{"http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808",
			[]string{"127.0.0.1:10809 (http)", "127.0.0.1:10808 (socks)"}},
		{"socks=127.0.0.1:10808", []string{"127.0.0.1:10808 (socks)"}},
		{"http://127.0.0.1:7890/", []string{"127.0.0.1:7890 (http)"}},
		{"socks5://127.0.0.1:7891", []string{"127.0.0.1:7891 (socks)"}},
		{"localhost:2080", []string{"127.0.0.1:2080 (http)", "[::1]:2080 (http)"}},
		{"[::1]:8080", []string{"[::1]:8080 (http)"}},
		{"127.0.0.2:3128", []string{"127.0.0.2:3128 (http)"}},
		{"http=proxy.corp:3128;socks=127.0.0.1:1080", []string{"127.0.0.1:1080 (socks)"}},
		{"192.168.1.1:3128", nil},
		{"127.0.0.1", nil},
		{"127.0.0.1:0", nil},
		{"127.0.0.1:99999", nil},
		{"", nil},
	}
	for _, tt := range tests {
		var got []string
		for _, p := range ParseWinINet(tt.in) {
			got = append(got, p.String())
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("ParseWinINet(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestSystem reads this machine's settings. Run with NETGATE_NET_TESTS=1.
func TestSystem(t *testing.T) {
	if os.Getenv("NETGATE_NET_TESTS") == "" {
		t.Skip("set NETGATE_NET_TESTS=1 to run")
	}
	ps, err := System()
	t.Logf("System() on %s = %v, %v", runtime.GOOS, ps, err)
}
