package pfgate

import (
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"netgate/internal/config"
	"netgate/internal/egress"
)

// testConfig returns a finalized config with one rule of each kind plus an
// app rule pf must skip.
func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{
		ExpectedCountries: []string{"DE"},
		Rules: []config.Rule{
			{Name: "ai", Match: []string{"chatgpt.com", "*.openai.com", "203.0.113.0/24", "2001:db8:a1::/48"}},
			{Name: "terminal", Apps: []string{"Terminal"}, Match: []string{"example.org"}},
			{Name: "ads", Action: config.ActionBlock, Match: []string{"ads.example", "198.51.100.66"}},
			{Name: "bank", Action: config.ActionAllow, Match: []string{"bank.example"}},
		},
	}
	if err := cfg.Finalize(filepath.Join(t.TempDir(), "netgate.yaml")); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestSelectRules(t *testing.T) {
	specs, skipped := selectRules(testConfig(t))
	if !slices.Equal(skipped, []string{"terminal"}) {
		t.Errorf("skipped = %v, want [terminal]", skipped)
	}
	var got []string
	for _, sp := range specs {
		got = append(got, sp.Name+":"+sp.table+":"+sp.tag+":"+sp.Action+":"+strings.Join(sp.Countries, ","))
	}
	want := []string{"ai:ng_r0:NG_OK_0:check:DE", "ads:ng_r2:NG_OK_2:block:", "bank:ng_r3:NG_OK_3:allow:"}
	if !slices.Equal(got, want) {
		t.Errorf("specs = %v, want %v", got, want)
	}
	if len(specs[0].prefixes) != 2 || len(specs[1].prefixes) != 1 {
		t.Errorf("prefixes = %v / %v", specs[0].prefixes, specs[1].prefixes)
	}
}

func TestSpecIDChangesWithVerdictInputs(t *testing.T) {
	cfg := testConfig(t)
	a, _ := selectRules(cfg)
	cfg.Rules[0].Countries = []string{"NL"}
	b, _ := selectRules(cfg)
	cfg.OnUnknownCountry = config.ActionAllow
	c, _ := selectRules(cfg)
	if a[0].id == b[0].id || b[0].id == c[0].id {
		t.Errorf("ids did not change: %q %q %q", a[0].id, b[0].id, c[0].id)
	}
	if a[1].id != b[1].id {
		t.Errorf("unrelated rule id changed: %q → %q", a[1].id, b[1].id)
	}
}

func TestAssignLearnedFirstMatch(t *testing.T) {
	cfg := &config.Config{ExpectedCountries: []string{"DE"}, Rules: []config.Rule{
		{Name: "subs", Match: []string{"*.example.com"}},
		{Name: "apex", Action: config.ActionBlock, Match: []string{"example.com", "other.net"}},
	}}
	if err := cfg.Finalize("netgate.yaml"); err != nil {
		t.Fatal(err)
	}
	specs, _ := selectRules(cfg)
	now := time.Now()
	ip := netip.MustParseAddr
	learned := map[string]map[netip.Addr]time.Time{
		"www.example.com": {ip("192.0.2.1"): now, ip("2001:db8::1"): now},
		"example.com":     {ip("192.0.2.2"): now},
		"cdn.other.net":   {ip("192.0.2.3"): now, ip("192.0.2.1"): now},
		"unwatched.org":   {ip("192.0.2.4"): now},
	}
	got := assignLearned(specs, learned)
	want := [][]netip.Addr{
		{ip("192.0.2.1"), ip("2001:db8::1")}, // 192.0.2.1 is named by both: the earlier rule wins
		{ip("192.0.2.2"), ip("192.0.2.3")},
	}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("rule %d: %v, want %v", i, got[i], want[i])
		}
	}
}

// A CDN address shared by an allowed site and a watched one stays watched.
func TestAssignLearnedWatchedBeatsAllow(t *testing.T) {
	cfg := &config.Config{ExpectedCountries: []string{"DE"}, Rules: []config.Rule{
		{Name: "bank", Action: config.ActionAllow, Match: []string{"bank.example"}},
		{Name: "ai", Match: []string{"chatgpt.com"}},
		{Name: "ads", Action: config.ActionBlock, Match: []string{"ads.example"}},
	}}
	if err := cfg.Finalize("netgate.yaml"); err != nil {
		t.Fatal(err)
	}
	specs, _ := selectRules(cfg)
	now := time.Now()
	ip := netip.MustParseAddr
	got := assignLearned(specs, map[string]map[netip.Addr]time.Time{
		"bank.example": {ip("104.18.1.1"): now, ip("104.18.9.9"): now},
		"chatgpt.com":  {ip("104.18.1.1"): now, ip("104.18.2.2"): now},
		"ads.example":  {ip("104.18.2.2"): now, ip("104.18.9.9"): now},
	})
	want := [][]netip.Addr{nil, {ip("104.18.1.1"), ip("104.18.2.2")}, {ip("104.18.9.9")}}
	for i := range want {
		if !slices.Equal(got[i], want[i]) {
			t.Errorf("rule %s: %v, want %v", specs[i].Name, got[i], want[i])
		}
	}
}

func TestLearnable(t *testing.T) {
	for s, want := range map[string]bool{
		"104.18.32.47": true, "2606:4700::1": true, "192.0.2.1": true,
		"0.0.0.0": false, "127.0.0.1": false, "::1": false, "::": false, "10.1.2.3": false,
		"192.168.1.1": false, "fd00::1": false, "169.254.1.1": false, "fe80::1": false,
		"224.0.0.251": false, "ff02::fb": false, "255.255.255.255": false,
	} {
		if got := learnable(netip.MustParseAddr(s)); got != want {
			t.Errorf("learnable(%s) = %v", s, got)
		}
	}
}

func TestBuildTables(t *testing.T) {
	pfx := netip.MustParsePrefix
	ip := netip.MustParseAddr
	tests := []struct {
		name    string
		static  [][]netip.Prefix
		learned [][]netip.Addr
		want    [][]string
	}{
		{
			name:    "disjoint",
			static:  [][]netip.Prefix{{pfx("203.0.113.0/24")}, nil},
			learned: [][]netip.Addr{{ip("192.0.2.1"), ip("2001:db8::1")}, {ip("198.51.100.1")}},
			want:    [][]string{{"192.0.2.1", "203.0.113.0/24", "2001:db8::1"}, {"198.51.100.1"}},
		},
		{
			name:    "earlier host inside later network becomes an exception",
			static:  [][]netip.Prefix{{pfx("10.1.2.3/32")}, {pfx("10.0.0.0/8")}},
			learned: [][]netip.Addr{{ip("10.9.9.9")}, nil},
			want:    [][]string{{"10.1.2.3", "10.9.9.9"}, {"10.0.0.0/8", "!10.1.2.3", "!10.9.9.9"}},
		},
		{
			name:    "earlier network shadows later entries",
			static:  [][]netip.Prefix{{pfx("10.0.0.0/8")}, {pfx("10.1.0.0/16"), pfx("192.0.2.0/24")}},
			learned: [][]netip.Addr{nil, {ip("10.2.3.4"), ip("8.8.8.8")}},
			want:    [][]string{{"10.0.0.0/8"}, {"8.8.8.8", "192.0.2.0/24"}},
		},
		{
			name:    "nested exceptions across three rules",
			static:  [][]netip.Prefix{{pfx("10.1.0.0/16")}, {pfx("10.0.0.0/8")}, {pfx("0.0.0.0/0")}},
			learned: [][]netip.Addr{nil, nil, nil},
			want:    [][]string{{"10.1.0.0/16"}, {"10.0.0.0/8", "!10.1.0.0/16"}, {"0.0.0.0/0", "!10.0.0.0/8"}},
		},
		{
			name:    "IPv6 and duplicates",
			static:  [][]netip.Prefix{{pfx("2001:db8::/32"), pfx("2001:db8::/32")}, {pfx("::/0")}},
			learned: [][]netip.Addr{{ip("2001:db8::5")}, {ip("2001:db8::5"), ip("2a00::1")}},
			want:    [][]string{{"2001:db8::/32", "2001:db8::5"}, {"::/0", "2a00::1", "!2001:db8::/32"}},
		},
		{
			name:    "families do not cover each other",
			static:  [][]netip.Prefix{{pfx("0.0.0.0/0")}, nil},
			learned: [][]netip.Addr{nil, {ip("2001:db8::1"), ip("::ffff:192.0.2.1")}},
			want:    [][]string{{"0.0.0.0/0"}, {"2001:db8::1"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := buildTables(tt.static, tt.learned)
			for i := range tt.want {
				if !slices.Equal(got[i].Entries, tt.want[i]) {
					t.Errorf("table %d = %v, want %v", i, got[i].Entries, tt.want[i])
				}
				if n := len(tt.want[i]) - strings.Count(strings.Join(tt.want[i], " "), "!"); got[i].Count != n {
					t.Errorf("table %d count = %d, want %d", i, got[i].Count, n)
				}
			}
		})
	}
}

// pfTableMatch emulates a pf table lookup: the longest matching prefix
// decides, and a negated entry means "no match".
func pfTableMatch(entries []string, a netip.Addr) bool {
	best, match := -1, false
	for _, e := range entries {
		neg := strings.HasPrefix(e, "!")
		e = strings.TrimPrefix(e, "!")
		p, err := netip.ParsePrefix(e)
		if err != nil {
			addr := netip.MustParseAddr(e)
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		if p.Contains(a) && p.Bits() > best {
			best, match = p.Bits(), !neg
		}
	}
	return match
}

// TestBuildTablesFirstMatch checks that every address lands in exactly the
// table of the first rule that covers it.
func TestBuildTablesFirstMatch(t *testing.T) {
	pfx := netip.MustParsePrefix
	ip := netip.MustParseAddr
	static := [][]netip.Prefix{{pfx("10.1.0.0/16")}, {pfx("10.0.0.0/8"), pfx("192.0.2.7/32")}, {pfx("0.0.0.0/1")}}
	learned := [][]netip.Addr{{ip("10.200.0.1")}, {ip("10.1.2.3"), ip("8.8.8.8")}, {ip("8.8.8.8"), ip("10.1.9.9")}}
	tables := buildTables(static, learned)
	firstRule := func(a netip.Addr) int {
		for i := range static {
			if slices.ContainsFunc(static[i], func(p netip.Prefix) bool { return p.Contains(a) }) || slices.Contains(learned[i], a) {
				return i
			}
		}
		return -1
	}
	for _, s := range []string{"10.1.2.3", "10.1.9.9", "10.200.0.1", "10.2.0.1", "8.8.8.8", "8.8.4.4", "192.0.2.7", "192.0.2.8", "200.0.0.1"} {
		a := ip(s)
		want := firstRule(a)
		for i, tc := range tables {
			if got := pfTableMatch(tc.Entries, a); got != (i == want) {
				t.Errorf("%s in table %d = %v, want first rule %d (tables %v)", s, i, got, want, tables)
			}
		}
	}
}

func TestResolvable(t *testing.T) {
	specs, _ := selectRules(testConfig(t))
	if got := resolvable(specs); !slices.Equal(got, []string{"ads.example", "bank.example", "chatgpt.com"}) {
		t.Errorf("resolvable = %v", got)
	}
}

func TestRenderRuleset(t *testing.T) {
	specs, _ := selectRules(testConfig(t)) // ai (check), ads (block), bank (allow)
	tests := []struct {
		name    string
		allowed [][2][]string
		want    string
		refs    []ruleRef
	}{
		{
			name:    "IPv4 through the VPN only",
			allowed: [][2][]string{{{"utun16"}, nil}, {}, {}},
			want: `# Generated by netgate (pf backend); replaced on every change.
table <ng_r0> persist
table <ng_r2> persist
table <ng_r3> persist
# rule ai: check, allowed countries DE
pass out on utun16 inet to <ng_r0> tag NG_OK_0 no state
block drop out log quick inet to <ng_r0> ! tagged NG_OK_0
block drop out log quick inet6 to <ng_r0>
# rule ads: block
block drop out log quick to <ng_r2>
# rule bank: allow (table only, keeps its addresses out of later rules)
`,
			refs: []ruleRef{{0, 4, true}, {0, 4, false}, {0, 6, false}, {1, 0, false}},
		},
		{
			name:    "no interface allowed",
			allowed: nil,
			want: `# Generated by netgate (pf backend); replaced on every change.
table <ng_r0> persist
table <ng_r2> persist
table <ng_r3> persist
# rule ai: check, allowed countries DE
block drop out log quick inet to <ng_r0>
block drop out log quick inet6 to <ng_r0>
# rule ads: block
block drop out log quick to <ng_r2>
# rule bank: allow (table only, keeps its addresses out of later rules)
`,
			refs: []ruleRef{{0, 4, false}, {0, 6, false}, {1, 0, false}},
		},
		{
			name:    "several interfaces, both families",
			allowed: [][2][]string{{{"en0", "utun16"}, {"en0"}}, {}, {}},
			want: `# Generated by netgate (pf backend); replaced on every change.
table <ng_r0> persist
table <ng_r2> persist
table <ng_r3> persist
# rule ai: check, allowed countries DE
pass out on en0 inet to <ng_r0> tag NG_OK_0 no state
pass out on utun16 inet to <ng_r0> tag NG_OK_0 no state
block drop out log quick inet to <ng_r0> ! tagged NG_OK_0
pass out on en0 inet6 to <ng_r0> tag NG_OK_0 no state
block drop out log quick inet6 to <ng_r0> ! tagged NG_OK_0
# rule ads: block
block drop out log quick to <ng_r2>
# rule bank: allow (table only, keeps its addresses out of later rules)
`,
			refs: []ruleRef{{0, 4, true}, {0, 4, true}, {0, 4, false}, {0, 6, true}, {0, 6, false}, {1, 0, false}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, refs := renderRuleset(specs, tt.allowed)
			if got != tt.want {
				t.Errorf("ruleset:\n%s\nwant:\n%s", got, tt.want)
			}
			if !slices.Equal(refs, tt.refs) {
				t.Errorf("refs = %v, want %v", refs, tt.refs)
			}
			// One pf rule per non-comment, non-table line.
			n := 0
			for _, l := range strings.Split(got, "\n") {
				if l != "" && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "table ") {
					n++
				}
			}
			if n != len(refs) {
				t.Errorf("%d rule lines but %d refs", n, len(refs))
			}
		})
	}
}

func TestRenderRulesetCommentSafe(t *testing.T) {
	cfg := &config.Config{ExpectedCountries: []string{"DE"}, Rules: []config.Rule{
		{Name: "evil\npass out all\\", Match: []string{"x.example"}},
		{Name: "Банк (RU)", Action: config.ActionAllow, Match: []string{"bank.example"}},
	}}
	if err := cfg.Finalize("netgate.yaml"); err != nil {
		t.Fatal(err)
	}
	specs, _ := selectRules(cfg)
	got, _ := renderRuleset(specs, nil)
	if strings.Contains(got, "\npass out all") || strings.Contains(got, `\`) {
		t.Errorf("rule name escaped its comment:\n%s", got)
	}
	if !strings.Contains(got, "# rule Банк (RU): allow") {
		t.Errorf("readable name lost:\n%s", got)
	}
}

func TestSummary(t *testing.T) {
	specs, _ := selectRules(testConfig(t))
	infos := map[ifaceKey]*egress.Info{{"utun16", 4}: {Country: "DE"}, {"en0", 6}: {Country: "RU"}}
	tests := []struct {
		spec    int
		allowed [2][]string
		want    string
	}{
		{0, [2][]string{{"utun16"}, {"utun16"}}, "rule ai: allowed via utun16 (DE); blocked elsewhere; 37 addresses"},
		{0, [2][]string{{"utun16"}, nil}, "rule ai: allowed IPv4 via utun16 (DE), IPv6 via nothing; blocked elsewhere; 37 addresses"},
		{0, [2][]string{}, "rule ai: blocked on every interface (none verified in [DE]); 37 addresses"},
		{1, [2][]string{}, "rule ads: blocked everywhere; 37 addresses"},
		{2, [2][]string{}, "rule bank: allowed (pf only keeps these addresses out of later rules); 37 addresses"},
	}
	for _, tt := range tests {
		if got := specs[tt.spec].summary(tt.allowed, infos, 37); got != tt.want {
			t.Errorf("summary = %q, want %q", got, tt.want)
		}
	}
}

func TestAnchorEvaluated(t *testing.T) {
	def := `# Default PF configuration file.
scrub-anchor "com.apple/*"
anchor "com.apple/*"
load anchor "com.apple" from "/etc/pf.anchors/com.apple"
`
	tests := []struct {
		conf, anchor string
		want         bool
	}{
		{def, "com.apple/netgate", true},
		{def, "netgate", false},
		{"#anchor \"com.apple/*\"\n", "com.apple/netgate", false},
		{"anchor netgate\n", "netgate", true},
		{"anchor \"com.apple/netgate\" out\n", "com.apple/netgate", true},
		{"load anchor \"com.apple/*\" from \"x\"\n", "com.apple/netgate", false},
	}
	for _, tt := range tests {
		if got := anchorEvaluated(tt.conf, tt.anchor); got != tt.want {
			t.Errorf("anchorEvaluated(%q, %q) = %v", tt.conf, tt.anchor, got)
		}
	}
}

func TestAnchorNames(t *testing.T) {
	for _, a := range []string{"com.apple/netgate", "netgate", "a/b/c_d-1"} {
		if err := validAnchor(a); err != nil {
			t.Errorf("validAnchor(%q) = %v", a, err)
		}
	}
	for _, a := range []string{"", "/x", "x/", "_x", "a b", `a"b`, "a//b", "a\nb"} {
		if validAnchor(a) == nil {
			t.Errorf("validAnchor(%q) accepted", a)
		}
	}
	if got := anchorBase("com.apple/netgate"); got != "netgate" {
		t.Errorf("anchorBase = %q", got)
	}
	if got := anchorBase("x/a-very-long-anchor-name"); got != "a-very-long-anc" {
		t.Errorf("anchorBase truncation = %q", got)
	}
}

func TestCandidates(t *testing.T) {
	ip := netip.MustParseAddr
	ifs := []netIface{
		{Name: "lo0", Index: 1, Flags: net.FlagUp | net.FlagLoopback, Addrs: []netip.Addr{ip("127.0.0.1"), ip("::1")}},
		{Name: "en0", Index: 4, Flags: net.FlagUp, Addrs: []netip.Addr{ip("fe80::1"), ip("192.168.1.10"), ip("2001:db8::10"), ip("2001:db8::9")}},
		{Name: "en1", Index: 5, Flags: 0, Addrs: []netip.Addr{ip("192.168.2.10")}},
		{Name: "utun3", Index: 20, Flags: net.FlagUp | net.FlagPointToPoint, Addrs: []netip.Addr{ip("fe80::2")}},
		{Name: "utun16", Index: 33, Flags: net.FlagUp | net.FlagPointToPoint, Addrs: []netip.Addr{ip("10.8.0.2")}},
		{Name: "bad name", Index: 40, Flags: net.FlagUp, Addrs: []netip.Addr{ip("192.0.2.1")}},
	}
	got := candidates(ifs)
	want := map[ifaceKey]string{
		{"en0", 4}:    "#4 192.168.1.10",
		{"en0", 6}:    "#4 2001:db8::10,2001:db8::9",
		{"utun16", 4}: "#33 10.8.0.2",
	}
	if len(got) != len(want) {
		t.Fatalf("candidates = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("candidates[%v] = %q, want %q", k, got[k], v)
		}
	}
}

// BenchmarkBuildTables: two rules with 20k CIDRs each (e.g. lists from
// files) and 5k learned addresses, recomputed on every DNS update.
func BenchmarkBuildTables(b *testing.B) {
	static := make([][]netip.Prefix, 3)
	for r := range 2 {
		for i := range 20000 {
			a := netip.AddrFrom4([4]byte{byte(10 + r), byte(i >> 8), byte(i), 0})
			static[r] = append(static[r], netip.PrefixFrom(a, 24))
		}
	}
	static[2] = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	learned := make([][]netip.Addr, 3)
	for i := range 5000 {
		learned[i%3] = append(learned[i%3], netip.AddrFrom4([4]byte{11, byte(i >> 8), byte(i), 7}))
	}
	for b.Loop() {
		buildTables(static, learned)
	}
}
