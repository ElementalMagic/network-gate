package egress

import (
	"net"
	"net/netip"
	"testing"
)

func TestIsVirtualName(t *testing.T) {
	tests := []struct {
		name    string
		virtual bool
	}{
		{"en0", false},
		{"en5", false},
		{"eth0", false},
		{"enp3s0", false},
		{"wlan0", false},
		{"wlp2s0", false},
		{"Ethernet", false},
		{"Wi-Fi", false},
		{"utun4", true},
		{"tun0", true},
		{"tap0", true},
		{"wg0", true},
		{"ppp0", true},
		{"ipsec0", true},
		{"gif0", true},
		{"stf0", true},
		{"awdl0", true},
		{"llw0", true},
		{"bridge0", true},
		{"anpi0", true},
		{"ap1", true},
		{"vmenet0", true},
		{"vmnet8", true},
		{"vboxnet0", true},
		{"docker0", true},
		{"br-1a2b3c", true},
		{"veth12ab", true},
		{"virbr0", true},
		{"zt3jnkd7", true},
		{"tailscale0", true},
		{"Tailscale", true},
		{"lo0", true},
		{"lo", true},
		{"vEthernet (WSL)", true},
		{"Loopback Pseudo-Interface 1", true},
	}
	for _, tt := range tests {
		if got := isVirtualName(tt.name); got != tt.virtual {
			t.Errorf("isVirtualName(%q) = %v, want %v", tt.name, got, tt.virtual)
		}
	}
}

func TestPickPhysical(t *testing.T) {
	up := net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning
	tests := []struct {
		name  string
		cands []candidate
		want  string
	}{
		{
			name: "macOS wifi with VPN",
			cands: []candidate{
				{"lo0", 1, net.FlagUp | net.FlagLoopback, false},
				{"en0", 11, up, true},
				{"awdl0", 12, up, false},
				{"utun4", 20, net.FlagUp | net.FlagPointToPoint, true},
				{"bridge100", 25, up, true},
			},
			want: "en0",
		},
		{
			name: "preferred prefix beats lower index",
			cands: []candidate{
				{"usb0", 2, up, true},
				{"eth1", 5, up, true},
			},
			want: "eth1",
		},
		{
			name: "lowest index among preferred",
			cands: []candidate{
				{"en7", 9, up, true},
				{"en1", 6, up, true},
				{"wlan0", 8, up, true},
			},
			want: "en1",
		},
		{
			name: "falls back to unknown names",
			cands: []candidate{
				{"usb1", 7, up, true},
				{"usb0", 4, up, true},
			},
			want: "usb0",
		},
		{
			name: "skips down, no-IPv4, point-to-point and virtual",
			cands: []candidate{
				{"en0", 4, net.FlagBroadcast, true},
				{"en1", 5, up, false},
				{"eth0", 6, up | net.FlagPointToPoint, true},
				{"docker0", 7, up, true},
				{"wlan0", 8, up, true},
			},
			want: "wlan0",
		},
		{
			name: "nothing eligible",
			cands: []candidate{
				{"lo0", 1, net.FlagUp | net.FlagLoopback, true},
				{"utun0", 2, net.FlagUp | net.FlagPointToPoint, true},
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := pickPhysical(tt.cands)
			if got != tt.want || ok != (tt.want != "") {
				t.Fatalf("pickPhysical = %q, %v; want %q", got, ok, tt.want)
			}
		})
	}
}

func TestBindAddr(t *testing.T) {
	addrs := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	tests := []struct {
		name   string
		addrs  []netip.Addr
		family int
		want   string
	}{
		{"private v4", addrs("fe80::1", "192.168.1.5"), 4, "192.168.1.5"},
		{"public beats private", addrs("10.0.0.2", "203.0.113.9"), 4, "203.0.113.9"},
		{"global v6 beats ULA and link-local", addrs("fe80::1", "fd00::5", "2001:db8::5", "192.168.1.5"), 6, "2001:db8::5"},
		{"link-local only", addrs("fe80::1", "169.254.3.3"), 4, ""},
		{"link-local only v6", addrs("fe80::1", "169.254.3.3"), 6, ""},
		{"loopback", addrs("127.0.0.1", "::1"), 4, "127.0.0.1"},
	}
	for _, tt := range tests {
		got := bindAddr(tt.addrs, tt.family)
		if (tt.want == "" && got.IsValid()) || (tt.want != "" && got != netip.MustParseAddr(tt.want)) {
			t.Errorf("%s: bindAddr = %v, want %q", tt.name, got, tt.want)
		}
	}
}

func TestRouteForLoopback(t *testing.T) {
	iface, local, err := RouteFor(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	if ifi.Flags&net.FlagLoopback == 0 {
		t.Fatalf("RouteFor(127.0.0.1) = %q, not a loopback interface", iface)
	}
	if !local.IsLoopback() || !local.Is4() {
		t.Fatalf("local = %v, want an IPv4 loopback address", local)
	}

	// An IPv4-mapped destination routes like plain IPv4.
	iface2, _, err := RouteFor(netip.MustParseAddr("::ffff:127.0.0.1"))
	if err != nil || iface2 != iface {
		t.Fatalf("RouteFor(::ffff:127.0.0.1) = %q, %v; want %q", iface2, err, iface)
	}
	if _, _, err := RouteFor(netip.Addr{}); err == nil {
		t.Fatal("RouteFor(invalid) succeeded")
	}
}

func TestPhysicalInterfacePreferred(t *testing.T) {
	if _, err := PhysicalInterface("netgate-missing0"); err == nil {
		t.Fatal("missing preferred interface accepted")
	}
	lo := loopbackName(t)
	if got, err := PhysicalInterface(lo); err != nil || got != lo {
		t.Fatalf("PhysicalInterface(%q) = %q, %v", lo, got, err)
	}
	// Autodetection depends on the host; just make sure it doesn't pick junk.
	if got, err := PhysicalInterface("auto"); err == nil && isVirtualName(got) {
		t.Fatalf("PhysicalInterface(auto) = %q, a virtual interface", got)
	} else {
		t.Logf("PhysicalInterface(auto) = %q, %v", got, err)
	}
}

func TestInterfaceFingerprintStable(t *testing.T) {
	a, err := interfaceFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	b, err := interfaceFingerprint()
	if err != nil {
		t.Fatal(err)
	}
	if a == "" || a != b {
		t.Fatalf("fingerprint unstable or empty:\n%s\n---\n%s", a, b)
	}
}

func loopbackName(t *testing.T) string {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback != 0 && ifi.Flags&net.FlagUp != 0 {
			return ifi.Name
		}
	}
	t.Skip("no loopback interface")
	return ""
}
