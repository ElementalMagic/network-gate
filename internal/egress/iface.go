package egress

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
)

// RouteFor returns the interface name and local source address the kernel
// would use to reach dst. No packets are sent: connecting a UDP socket only
// performs the route lookup.
func RouteFor(dst netip.Addr) (iface string, local netip.Addr, err error) {
	if !dst.IsValid() {
		return "", netip.Addr{}, errors.New("egress: invalid destination address")
	}
	dst = dst.Unmap()
	network := "udp6"
	if dst.Is4() {
		network = "udp4"
	}
	c, err := net.DialUDP(network, nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 53)))
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("egress: no route to %s: %w", dst, err)
	}
	local = c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.Close()
	iface, err = InterfaceForAddr(local)
	if err != nil {
		return "", netip.Addr{}, err
	}
	return iface, local.WithZone(""), nil
}

// InterfaceForAddr finds the interface owning a local address.
func InterfaceForAddr(a netip.Addr) (string, error) {
	if z := a.Zone(); z != "" {
		if ifi, err := net.InterfaceByName(z); err == nil {
			return ifi.Name, nil
		}
	}
	a = a.WithZone("")
	ifs, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("egress: list interfaces: %w", err)
	}
	for i := range ifs {
		if slices.Contains(ifaceAddrs(&ifs[i]), a) {
			return ifs[i].Name, nil
		}
	}
	return "", fmt.Errorf("egress: no interface has address %s", a)
}

// BindSocket pins a TCP connection to the interface whose exit was checked.
func BindSocket(iface string, dst netip.Addr, raw syscall.RawConn) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	control := bindControl(ifi, familyOf(dst))
	if control != nil {
		return control("", "", raw)
	}
	return nil
}

// PhysicalInterface returns the interface that carries traffic outside any
// tunnel. A preferred name other than "" or "auto" is only checked to exist
// and be up. Otherwise the best up, non-loopback, non-point-to-point,
// non-virtual interface with a global-unicast IPv4 address is chosen.
func PhysicalInterface(preferred string) (string, error) {
	if preferred != "" && !strings.EqualFold(preferred, "auto") {
		ifi, err := net.InterfaceByName(preferred)
		if err != nil {
			return "", fmt.Errorf("egress: source interface %q: %w", preferred, err)
		}
		if ifi.Flags&net.FlagUp == 0 {
			return "", fmt.Errorf("egress: source interface %q is down", preferred)
		}
		return ifi.Name, nil
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("egress: list interfaces: %w", err)
	}
	cands := make([]candidate, 0, len(ifs))
	for i := range ifs {
		ifi := &ifs[i]
		c := candidate{Name: ifi.Name, Index: ifi.Index, Flags: ifi.Flags}
		if eligible(c) { // skip the address lookup for obvious rejects
			c.HasIPv4 = slices.ContainsFunc(ifaceAddrs(ifi), func(a netip.Addr) bool {
				return a.Is4() && a.IsGlobalUnicast()
			})
		}
		cands = append(cands, c)
	}
	if name, ok := pickPhysical(cands); ok {
		return name, nil
	}
	return "", errors.New("egress: no physical interface with an IPv4 address is up")
}

type candidate struct {
	Name    string
	Index   int
	Flags   net.Flags
	HasIPv4 bool // has a global-unicast IPv4 address
}

// virtualPrefixes are name prefixes of tunnel, VPN, VM, container and other
// non-physical interfaces (matched case-insensitively).
var virtualPrefixes = []string{
	"utun", "tun", "tap", "wg", "ppp", "ipsec", "gif", "stf", "awdl", "llw",
	"bridge", "anpi", "ap", "vmenet", "vmnet", "vboxnet", "docker", "br-",
	"veth", "virbr", "zt", "tailscale", "lo",
}

func isVirtualName(name string) bool {
	n := strings.ToLower(name)
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

func hasPhysicalPrefix(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "en") || strings.HasPrefix(n, "eth") || strings.HasPrefix(n, "wl")
}

func eligible(c candidate) bool {
	return c.Flags&net.FlagUp != 0 &&
		c.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 &&
		!isVirtualName(c.Name)
}

// pickPhysical chooses among eligible candidates with IPv4, preferring
// en*/eth*/wl* names, then the lowest interface index.
func pickPhysical(cands []candidate) (string, bool) {
	var best *candidate
	for i := range cands {
		c := &cands[i]
		if !c.HasIPv4 || !eligible(*c) {
			continue
		}
		if best == nil {
			best = c
			continue
		}
		cp, bp := hasPhysicalPrefix(c.Name), hasPhysicalPrefix(best.Name)
		if (cp && !bp) || (cp == bp && c.Index < best.Index) {
			best = c
		}
	}
	if best == nil {
		return "", false
	}
	return best.Name, true
}

// ifaceAddrs returns the interface's addresses, unmapped and without zones.
func ifaceAddrs(ifi *net.Interface) []netip.Addr {
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out
}

// bindAddr picks the address of the given family to bind probes to:
// public over private over loopback; link-local addresses are never used.
func bindAddr(addrs []netip.Addr, family int) netip.Addr {
	var best netip.Addr
	bestRank := 0
	for _, a := range addrs {
		if familyOf(a) != family {
			continue
		}
		rank := 0
		switch {
		case a.IsGlobalUnicast() && !a.IsPrivate():
			rank = 3
		case a.IsGlobalUnicast():
			rank = 2
		case a.IsLoopback():
			rank = 1
		}
		if rank > bestRank {
			best, bestRank = a, rank
		}
	}
	return best
}

// localAddr is bindAddr for the named interface; invalid if it has none.
func localAddr(name string, family int) netip.Addr {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}
	}
	return bindAddr(ifaceAddrs(ifi), family)
}

// interfaceFingerprint summarizes every interface's name, flags and addresses.
// Apple's AWDL/low-latency WLAN peer-to-peer interfaces are skipped: they flap
// constantly and never carry routed traffic.
func interfaceFingerprint() (string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	lines := make([]string, 0, len(ifs))
	for i := range ifs {
		ifi := &ifs[i]
		if strings.HasPrefix(ifi.Name, "awdl") || strings.HasPrefix(ifi.Name, "llw") {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			return "", err
		}
		as := make([]string, len(addrs))
		for j, a := range addrs {
			as[j] = a.String()
		}
		slices.Sort(as)
		lines = append(lines, ifi.Name+" "+ifi.Flags.String()+" "+strings.Join(as, ","))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n"), nil
}
