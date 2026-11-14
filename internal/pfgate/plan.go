package pfgate

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"netgate/internal/config"
	"netgate/internal/egress"
)

// ruleSpec is a configured rule that pf enforces.
type ruleSpec struct {
	Index     int // position in config.Rules; names the table and the tag
	Name      string
	Action    string
	Countries []string // allowed countries of a check rule

	table    string
	tag      string
	id       string // changes whenever an input of the rule's verdicts changes
	rule     *config.Rule
	prefixes []netip.Prefix
}

// selectRules returns the rules pf enforces, in config order, and the names
// of rules limited to apps, which pf cannot enforce because it does not know
// which process sent a packet.
func selectRules(cfg *config.Config) (specs []ruleSpec, skipped []string) {
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if len(r.Apps) > 0 {
			skipped = append(skipped, r.Name)
			continue
		}
		if r.Matcher == nil {
			continue
		}
		sp := ruleSpec{
			Index: i, Name: r.Name, Action: r.Action,
			table: fmt.Sprintf("ng_r%d", i), tag: fmt.Sprintf("NG_OK_%d", i),
			rule: r, prefixes: r.Matcher.Prefixes(),
		}
		if r.Action == config.ActionCheck {
			sp.Countries = cfg.RuleCountries(r)
		}
		sp.id = fmt.Sprintf("%d|%s|%s|%s|%s|%s|%t", i, r.Name, r.Action, r.Check,
			strings.Join(sp.Countries, ","), cfg.OnUnknownCountry, cfg.Geo.Strict)
		specs = append(specs, sp)
	}
	return specs, skipped
}

// appPlan is how pf hands the traffic of rules limited to apps to netgate's
// relay, which knows the program behind each connection: pf only sees
// addresses, so user TCP to the rules' destinations is redirected.
type appPlan struct {
	specs []ruleSpec // app rules with addresses: only their destinations are redirected
	all   bool       // an app rule covers every destination: all user TCP to the internet is redirected
	names []string   // every rule limited to apps
}

// selectAppRules collects the rules limited to apps. Their tables are kept
// apart from the first-match tables of selectRules: an app rule must not
// take addresses away from a later rule that applies to every program.
func selectAppRules(cfg *config.Config) appPlan {
	var p appPlan
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if len(r.Apps) == 0 {
			continue
		}
		p.names = append(p.names, r.Name)
		if r.AllDestinations() {
			p.all = true
			continue
		}
		if r.Matcher != nil {
			p.specs = append(p.specs, ruleSpec{Index: i, Name: r.Name, Action: r.Action, rule: r, prefixes: r.Matcher.Prefixes()})
		}
	}
	return p
}

func (p appPlan) active() bool { return p.all || len(p.specs) > 0 }

// appEntries is the content of <ng_apps>: every app rule's prefixes and the
// learned addresses of its domains.
func appEntries(specs []ruleSpec, learned map[string]map[netip.Addr]time.Time) []string {
	set := map[netip.Prefix]bool{}
	for _, sp := range specs {
		for _, p := range sp.prefixes {
			set[p] = true
		}
	}
	for d, ips := range learned {
		if ruleForDomain(specs, d) < 0 {
			continue
		}
		for ip := range ips {
			ip = ip.Unmap().WithZone("")
			set[netip.PrefixFrom(ip, ip.BitLen())] = true
		}
	}
	keys := make([]netip.Prefix, 0, len(set))
	for p := range set {
		keys = append(keys, p)
	}
	slices.SortFunc(keys, netip.Prefix.Compare)
	out := make([]string, len(keys))
	for i, p := range keys {
		out[i] = prefixString(p)
	}
	return out
}

// Redirect configures how traffic of rules limited to apps reaches netgate.
type Redirect struct {
	Port           uint16 // netgate's relay listens on 127.0.0.1 and [::1] at this port; 0 = off
	PortLo, PortHi uint16 // source ports of the relay's own connections, which pf lets through
}

// redirectRules is what renderRuleset adds for an active appPlan.
type redirectRules struct {
	Redirect
	All  bool         // redirect all user TCP, not only <ng_apps>
	Self []netip.Addr // this machine's addresses: never redirected (netgate would loop)
}

// lanTable lists destinations never redirected: loopback, private and
// link-local networks, CGNAT/Tailscale, multicast and reserved space.
const lanTable = "table <ng_lan> const { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, " +
	"172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3, ::/127, fc00::/7, fe80::/10, ff00::/8 }\n"

// firstUserID: macOS gives people accounts from 501; system daemons and
// root (netgate itself) stay below and are never redirected.
const firstUserID = 501

// ruleForDomain returns the index of the first spec whose matcher accepts
// domain, or -1.
func ruleForDomain(specs []ruleSpec, domain string) int {
	return slices.IndexFunc(specs, func(sp ruleSpec) bool { return sp.rule.Matcher.MatchHost(domain) })
}

// assignLearned gives each learned address (domain → address → last seen)
// to one spec: among the first specs matching each of its domains, the
// earliest check/block rule, else the earliest allow rule. pf only sees the
// address, and a CDN address shared by an allowed site and a watched one must
// stay watched; an allow rule winning would let the watched site leak.
func assignLearned(specs []ruleSpec, learned map[string]map[netip.Addr]time.Time) [][]netip.Addr {
	owner := map[netip.Addr]int{}
	for d, ips := range learned {
		i := ruleForDomain(specs, d)
		if i < 0 {
			continue
		}
		for ip := range ips {
			if j, ok := owner[ip]; !ok || prefer(specs, i, j) {
				owner[ip] = i
			}
		}
	}
	out := make([][]netip.Addr, len(specs))
	for ip, i := range owner {
		out[i] = append(out[i], ip)
	}
	for i := range out {
		slices.SortFunc(out[i], netip.Addr.Compare)
	}
	return out
}

// prefer reports whether spec i should own a shared address rather than j.
func prefer(specs []ruleSpec, i, j int) bool {
	ai, aj := specs[i].Action == config.ActionAllow, specs[j].Action == config.ActionAllow
	if ai != aj {
		return aj
	}
	return i < j
}

// learnable reports whether a DNS answer may enter a table. Sinkhole answers
// (0.0.0.0, 127.0.0.1), split-horizon private addresses or a spoofed LAN
// packet would otherwise block localhost, the router or the DNS server
// itself; traffic to such addresses does not reveal the country anyway.
func learnable(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate()
}

// resolvable returns the domains of all specs that can be looked up directly
// ("example.com" entries; "*.example.com" has no name to resolve).
func resolvable(specs []ruleSpec) []string {
	var out []string
	for _, sp := range specs {
		withSubs, _ := sp.rule.Matcher.Domains()
		out = append(out, withSubs...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// tableContent is the desired content of one pf table.
type tableContent struct {
	Entries []string // pfctl syntax: "1.2.3.4", "10.0.0.0/8", "!10.1.2.3"
	Count   int      // positive entries
}

// buildTables computes every spec's table with first-match semantics: a
// table holds the spec's static prefixes and learned addresses minus
// whatever an earlier spec already covers. Entries fully covered by an
// earlier spec are dropped; earlier entries nested inside one of this spec's
// broader prefixes become "!" exceptions (pf tables match the longest
// prefix, so the exception wins). static and learned are indexed like specs.
func buildTables(static [][]netip.Prefix, learned [][]netip.Addr) []tableContent {
	var cov prefixSet // entries of the specs processed so far
	out := make([]tableContent, len(static))
	for i := range static {
		pos := slices.Clone(static[i])
		if i < len(learned) {
			for _, a := range learned[i] {
				a = a.Unmap().WithZone("")
				pos = append(pos, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		slices.SortFunc(pos, netip.Prefix.Compare)
		pos = slices.Compact(pos)

		var kept []netip.Prefix
		var nets prefixSet // kept entries that are networks
		for _, p := range pos {
			if !cov.covered(p, false) {
				kept = append(kept, p)
				if !p.IsSingleIP() {
					nets.add(p)
				}
			}
		}
		// Earlier entries inside this table's networks become exceptions,
		// except those nested in another exception (redundant: no kept
		// entry lies inside an earlier one).
		var excl []netip.Prefix
		var outer prefixSet
		if nets.len() > 0 {
			for _, e := range cov.all {
				if nets.covered(e, true) {
					excl = append(excl, e)
					if !e.IsSingleIP() {
						outer.add(e)
					}
				}
			}
			excl = slices.DeleteFunc(excl, func(e netip.Prefix) bool { return outer.covered(e, true) })
			slices.SortFunc(excl, netip.Prefix.Compare)
		}
		for _, p := range pos {
			cov.add(p)
		}

		tc := tableContent{Count: len(kept), Entries: make([]string, 0, len(kept)+len(excl))}
		for _, p := range kept {
			tc.Entries = append(tc.Entries, prefixString(p))
		}
		for _, p := range excl {
			tc.Entries = append(tc.Entries, "!"+prefixString(p))
		}
		out[i] = tc
	}
	return out
}

// prefixSet answers "does a member contain this prefix?" with one map
// lookup per distinct member prefix length, so large CIDR lists stay cheap.
type prefixSet struct {
	set  map[netip.Prefix]struct{}
	all  []netip.Prefix
	lens [2][]int // distinct lengths of IPv4 [0] and IPv6 [1] members, ascending
}

func (s *prefixSet) len() int { return len(s.all) }

func (s *prefixSet) add(p netip.Prefix) {
	if s.set == nil {
		s.set = map[netip.Prefix]struct{}{}
	}
	if _, ok := s.set[p]; ok {
		return
	}
	s.set[p] = struct{}{}
	s.all = append(s.all, p)
	f := familyIndex(p.Addr())
	if i, found := slices.BinarySearch(s.lens[f], p.Bits()); !found {
		s.lens[f] = slices.Insert(s.lens[f], i, p.Bits())
	}
}

// covered reports whether a member contains p: one of the same length or
// shorter, or (strict) only a strictly shorter one.
func (s *prefixSet) covered(p netip.Prefix, strict bool) bool {
	for _, l := range s.lens[familyIndex(p.Addr())] {
		if l > p.Bits() || strict && l == p.Bits() {
			break
		}
		if q, err := p.Addr().Prefix(l); err == nil {
			if _, ok := s.set[q]; ok {
				return true
			}
		}
	}
	return false
}

func familyIndex(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

func prefixString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// ruleRef says which spec (and address family; 0 = both) a pf rule number
// of the anchor belongs to, so pflog records can be attributed.
type ruleRef struct {
	Spec   int
	Family int
	Pass   bool
}

// renderRuleset generates the anchor's ruleset. allowed[i] holds the
// interfaces spec i may use for IPv4 ([0]) and IPv6 ([1]). Every pf rule is
// on its own line (no lists pfctl would expand), so the n-th rule line is pf
// rule number n; refs records what each number is.
//
// For a check rule, traffic to its table is tagged when it leaves through an
// allowed interface and dropped otherwise. The pass rules are not "quick", so
// rules evaluated after the anchor can still block, and "no state" makes pf
// evaluate every packet, so a verdict change also cuts existing connections.
//
// With rd set (rules limited to apps), user TCP to the rules' destinations
// is routed to lo0 and redirected to netgate's relay, which decides per
// program and connects on the program's behalf from a source port in
// [PortLo, PortHi]; those connections pass here, the relay already checked
// them. These rules come first so the address rules below cannot drop a
// connection that an app rule allows.
func renderRuleset(specs []ruleSpec, allowed [][2][]string, rd *redirectRules) (string, []ruleRef) {
	var b strings.Builder
	var refs []ruleRef
	b.WriteString("# Generated by netgate (pf backend); replaced on every change.\n")
	for _, sp := range specs {
		fmt.Fprintf(&b, "table <%s> persist\n", sp.table)
	}
	if rd != nil {
		refs = renderRedirect(&b, rd)
	}
	for i, sp := range specs {
		switch sp.Action {
		case config.ActionCheck:
			fmt.Fprintf(&b, "# rule %s: check, allowed countries %s\n", commentSafe(sp.Name), strings.Join(sp.Countries, ","))
			for f, af := range [2]string{"inet", "inet6"} {
				fam := 4 + 2*f
				var ifs []string
				if i < len(allowed) {
					ifs = allowed[i][f]
				}
				for _, ifn := range ifs {
					fmt.Fprintf(&b, "pass out on %s %s to <%s> tag %s no state\n", ifn, af, sp.table, sp.tag)
					refs = append(refs, ruleRef{Spec: i, Family: fam, Pass: true})
				}
				if len(ifs) > 0 {
					fmt.Fprintf(&b, "block drop out log quick %s to <%s> ! tagged %s\n", af, sp.table, sp.tag)
				} else {
					fmt.Fprintf(&b, "block drop out log quick %s to <%s>\n", af, sp.table)
				}
				refs = append(refs, ruleRef{Spec: i, Family: fam})
			}
		case config.ActionBlock:
			fmt.Fprintf(&b, "# rule %s: block\n", commentSafe(sp.Name))
			fmt.Fprintf(&b, "block drop out log quick to <%s>\n", sp.table)
			refs = append(refs, ruleRef{Spec: i})
		default:
			fmt.Fprintf(&b, "# rule %s: allow (table only, keeps its addresses out of later rules)\n", commentSafe(sp.Name))
		}
	}
	return b.String(), refs
}

// renderRedirect writes the tables, translation rules and leading filter
// rules for rules limited to apps (pf.conf order: tables, translation,
// filtering) and returns the refs of the filter rules it wrote.
func renderRedirect(b *strings.Builder, rd *redirectRules) []ruleRef {
	dst := "<ng_apps>"
	if rd.All {
		dst = "! <ng_lan>"
	} else {
		b.WriteString("table <ng_apps> persist\n")
	}
	b.WriteString(lanTable)
	self := make([]string, 0, len(rd.Self))
	for _, a := range rd.Self {
		self = append(self, a.Unmap().WithZone("").String())
	}
	slices.Sort(self)
	self = slices.Compact(self)
	fmt.Fprintf(b, "table <ng_self> const { %s }\n", strings.Join(append([]string{"127.0.0.1", "::1"}, self...), ", "))

	b.WriteString("# programs in rules limited to apps: user TCP goes through netgate's relay\n")
	b.WriteString("no rdr on lo0 proto tcp from any to <ng_self>\n")
	b.WriteString("no rdr on lo0 proto tcp from any to <ng_lan>\n")
	to := dst
	if rd.All {
		to = "any"
	}
	fmt.Fprintf(b, "rdr on lo0 inet proto tcp from any to %s -> 127.0.0.1 port %d\n", to, rd.Port)
	fmt.Fprintf(b, "rdr on lo0 inet6 proto tcp from any to %s -> ::1 port %d\n", to, rd.Port)

	var refs []ruleRef
	// The program's address may belong to a VPN interface whose own address
	// is routed into the tunnel (utun 198.18.0.1 -> utun): the relay's
	// replies would vanish into the VPN. reply-to sends them back through
	// lo0, where they reach the program.
	for _, f := range [2]struct{ af, lo string }{{"inet", "127.0.0.1"}, {"inet6", "::1"}} {
		fmt.Fprintf(b, "pass in quick on lo0 reply-to (lo0 %s) %s proto tcp from any to %s port %d flags S/SA keep state\n",
			f.lo, f.af, f.lo, rd.Port)
		refs = append(refs, ruleRef{Spec: -1, Pass: true})
	}
	fmt.Fprintf(b, "pass out quick proto tcp from any port %d:%d user 0 flags S/SA keep state\n", rd.PortLo, rd.PortHi)
	refs = append(refs, ruleRef{Spec: -1, Pass: true})
	for _, f := range [2]struct{ af, lo string }{{"inet", "127.0.0.1"}, {"inet6", "::1"}} {
		fmt.Fprintf(b, "pass out quick on ! lo0 route-to (lo0 %s) %s proto tcp from any to %s user >= %d flags S/SA keep state\n",
			f.lo, f.af, dst, firstUserID)
		refs = append(refs, ruleRef{Spec: -1, Pass: true})
	}
	if !rd.All {
		// QUIC and other UDP to these destinations cannot be relayed: drop it
		// so programs fall back to TCP. (Not for "all destinations": that
		// would also drop VPN protocols running over UDP.)
		fmt.Fprintf(b, "block drop out quick on ! lo0 proto udp from any to <ng_apps> user >= %d\n", firstUserID)
		refs = append(refs, ruleRef{Spec: -1})
	}
	return refs
}

// commentSafe keeps a rule name from breaking out of a pf.conf comment
// (newlines, or a trailing backslash that would continue the line).
func commentSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" _.,:()-", r) {
			return r
		}
		return '_'
	}, s)
}

// summary describes in one line what pf currently does for the rule, e.g.
// "rule ai: allowed via utun16 (DE); blocked elsewhere; 37 addresses".
func (sp ruleSpec) summary(allowed [2][]string, infos map[ifaceKey]*egress.Info, addrs int) string {
	var how string
	switch sp.Action {
	case config.ActionCheck:
		v4, v6 := allowed[0], allowed[1]
		switch {
		case len(v4) == 0 && len(v6) == 0:
			how = fmt.Sprintf("blocked on every interface (none verified in [%s])", strings.Join(sp.Countries, ","))
		case slices.Equal(v4, v6):
			how = "allowed via " + ifaceList(v4, 4, infos) + "; blocked elsewhere"
		default:
			how = "allowed IPv4 via " + ifaceList(v4, 4, infos) + ", IPv6 via " + ifaceList(v6, 6, infos) + "; blocked elsewhere"
		}
	case config.ActionBlock:
		how = "blocked everywhere"
	default:
		how = "allowed (pf only keeps these addresses out of later rules)"
	}
	return fmt.Sprintf("rule %s: %s; %d addresses", sp.Name, how, addrs)
}

func ifaceList(names []string, family int, infos map[ifaceKey]*egress.Info) string {
	if len(names) == 0 {
		return "nothing"
	}
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = n
		if info := infos[ifaceKey{n, family}]; info != nil && info.Country != "" {
			parts[i] += " (" + info.Country + ")"
		}
	}
	return strings.Join(parts, ", ")
}

var anchorRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*$`)

func validAnchor(a string) error {
	if !anchorRE.MatchString(a) {
		return fmt.Errorf("pf: invalid anchor name %q", a)
	}
	return nil
}

// anchorEvaluated reports whether the main ruleset text evaluates anchor,
// either by name or through a wildcard on its parent ("com.apple/*").
func anchorEvaluated(pfconf, anchor string) bool { return anchorEvaluatedBy(pfconf, anchor, "anchor") }

// anchorEvaluatedBy is anchorEvaluated for one kind of anchor statement:
// "anchor" (filter rules) or "rdr-anchor" (redirections).
func anchorEvaluatedBy(pfconf, anchor, keyword string) bool {
	want := []string{anchor}
	if i := strings.LastIndexByte(anchor, '/'); i >= 0 {
		want = append(want, anchor[:i]+"/*")
	}
	for _, line := range strings.Split(pfconf, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == keyword && slices.Contains(want, strings.Trim(f[1], `"`)) {
			return true
		}
	}
	return false
}

// anchorBase is the ruleset name pflog reports for rules in anchor: the last
// path component, truncated like the kernel's 16-byte field.
func anchorBase(anchor string) string {
	if i := strings.LastIndexByte(anchor, '/'); i >= 0 {
		anchor = anchor[i+1:]
	}
	if len(anchor) > pflogNameSize-1 {
		anchor = anchor[:pflogNameSize-1]
	}
	return anchor
}

// netIface is a network interface as seen when planning.
type netIface struct {
	Name  string
	Index int
	Flags net.Flags
	Addrs []netip.Addr
}

func systemInterfaces() ([]netIface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]netIface, 0, len(ifs))
	for _, ifi := range ifs {
		ni := netIface{Name: ifi.Name, Index: ifi.Index, Flags: ifi.Flags}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					ni.Addrs = append(ni.Addrs, ip.Unmap())
				}
			}
		}
		out = append(out, ni)
	}
	return out, nil
}

type ifaceKey struct {
	Name   string
	Family int // 4 or 6
}

var ifNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,14}$`)

// candidates returns the interfaces traffic to a watched address could leave
// through (up, not loopback, with a global unicast address of the family),
// each with a signature that changes when the interface is replaced or
// renumbered.
func candidates(ifs []netIface) map[ifaceKey]string {
	out := map[ifaceKey]string{}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || !ifNameRE.MatchString(ifi.Name) {
			continue
		}
		for _, fam := range [2]int{4, 6} {
			var addrs []string
			for _, a := range ifi.Addrs {
				if familyOf(a) == fam && a.IsGlobalUnicast() {
					addrs = append(addrs, a.WithZone("").String())
				}
			}
			if len(addrs) > 0 {
				slices.Sort(addrs)
				out[ifaceKey{ifi.Name, fam}] = fmt.Sprintf("#%d %s", ifi.Index, strings.Join(addrs, ","))
			}
		}
	}
	return out
}

func familyOf(a netip.Addr) int {
	if a.Unmap().Is4() {
		return 4
	}
	return 6
}
