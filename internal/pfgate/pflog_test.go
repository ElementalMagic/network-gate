package pfgate

import (
	"encoding/binary"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/packet"
	"netgate/internal/policy"
)

// pflogRecord builds a DLT_PFLOG capture: a 64-byte darwin pfloghdr
// (length 61, padded to BPF_WORDALIGN) followed by the packet.
func pflogRecord(h pflogHdr, ip []byte) []byte {
	b := make([]byte, 64, 64+len(ip))
	b[0], b[1], b[2], b[3] = pflogRealHdrLen, h.AF, h.Action, h.Reason
	copy(b[4:20], h.Ifname)
	copy(b[20:36], h.Ruleset)
	binary.BigEndian.PutUint32(b[36:], h.RuleNr)
	binary.BigEndian.PutUint32(b[40:], h.SubruleNr)
	binary.NativeEndian.PutUint32(b[44:], h.UID)
	binary.NativeEndian.PutUint32(b[48:], uint32(h.PID))
	binary.NativeEndian.PutUint32(b[52:], 0)    // rule_uid
	binary.NativeEndian.PutUint32(b[56:], 4242) // rule_pid
	b[60] = h.Dir
	b[61], b[62], b[63] = 0xaa, 0xbb, 0xcc // pad must be ignored
	return append(b, ip...)
}

func TestParsePflog(t *testing.T) {
	ip := ipv4Packet(6, "192.168.1.10", "104.18.32.47", tcpSegment(50000, 443), 0, 0)
	want := pflogHdr{AF: afInet, Action: pfDrop, Reason: 0, Ifname: "en0", Ruleset: "netgate",
		RuleNr: 5, SubruleNr: 3, UID: 501, PID: noPID, Dir: pfOut}
	h, pkt, err := parsePflog(pflogRecord(want, ip))
	if err != nil {
		t.Fatal(err)
	}
	if h != want {
		t.Errorf("header = %+v, want %+v", h, want)
	}
	if string(pkt) != string(ip) {
		t.Errorf("packet = %x, want %x", pkt, ip)
	}

	// Full-length names have no NUL terminator.
	h, _, err = parsePflog(pflogRecord(pflogHdr{Ifname: "abcdefghijklmnop", Ruleset: "0123456789abcdef"}, ip))
	if err != nil || h.Ifname != "abcdefghijklmnop" || h.Ruleset != "0123456789abcdef" {
		t.Errorf("long names: %+v, %v", h, err)
	}

	if _, _, err := parsePflog(make([]byte, 40)); err == nil {
		t.Error("short header accepted")
	}
	bad := pflogRecord(want, ip)
	bad[0] = 20
	if _, _, err := parsePflog(bad); err == nil {
		t.Error("bad length accepted")
	}
	if _, _, err := parsePflog(pflogRecord(want, nil)[:62]); err == nil {
		t.Error("header beyond the record accepted")
	}
}

// testView builds the view pflog attribution uses: rule ai (check) allowed
// via utun16 for IPv4 only, en0 probed in RU.
func testView(t *testing.T) *view {
	t.Helper()
	specs, _ := selectRules(testConfig(t))
	allowed := [][2][]string{{{"utun16"}, nil}, {}, {}}
	_, refs := renderRuleset(specs, allowed, nil)
	en0 := &egress.Info{Interface: "en0", Family: 4, Country: "RU", PublicIP: netip.MustParseAddr("95.2.2.2")}
	return &view{
		specs: specs, refs: refs,
		verdicts: map[vkey]verdict{
			{specs[0].id, ifaceKey{"en0", 4}}: {Reason: "visible country RU (95.2.2.2 via en0) is not in [DE]", Info: en0},
		},
		infos: map[ifaceKey]*egress.Info{{"en0", 4}: en0},
	}
}

func TestBlockEvent(t *testing.T) {
	v := testView(t)
	now := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	tcp, _ := packet.Parse(ipv4Packet(6, "192.168.1.10", "104.18.32.47", tcpSegment(50000, 443), 0, 0))

	// Rule 1 of the anchor is ai's IPv4 block rule.
	ev := v.blockEvent(pflogHdr{Ifname: "en0", Ruleset: "netgate", SubruleNr: 1}, tcp, []string{"chatgpt.com"}, now)
	want := eventlog.Event{
		Time: now, Verdict: eventlog.VerdictBlock, Backend: "pf", Proto: "tcp", Client: "192.168.1.10:50000",
		Host: "chatgpt.com", Port: 443, Rule: "ai", Action: "check", DestIP: "104.18.32.47", Interface: "en0",
		VisibleIP: "95.2.2.2", VisibleCountry: "RU", AllowedCountries: []string{"DE"},
		Reason: "pf: rule ai: interface en0 (RU) not allowed: visible country RU (95.2.2.2 via en0) is not in [DE]",
	}
	if !reflect.DeepEqual(ev, want) {
		t.Errorf("event =\n%+v\nwant\n%+v", ev, want)
	}

	// Unknown rule number (e.g. the ruleset was reloaded meanwhile): match
	// the destination like the engine does.
	udp6, _ := packet.Parse(ipv6Packet(17, "2001:db8::10", "2001:db8:a1::1", udpSegment(60000, 443, nil)))
	ev = v.blockEvent(pflogHdr{Ifname: "utun16", SubruleNr: ^uint32(0)}, udp6, nil, now)
	if ev.Rule != "ai" || ev.Proto != "udp" || ev.Host != "2001:db8:a1::1" ||
		ev.Reason != "pf: rule ai: interface utun16 (country unknown) not allowed: not verified" {
		t.Errorf("fallback event = %+v", ev)
	}

	// A pass rule number is never a block; ads is found by its address.
	ads, _ := packet.Parse(ipv4Packet(17, "192.168.1.10", "198.51.100.66", udpSegment(5000, 443, nil), 0, 0))
	ev = v.blockEvent(pflogHdr{Ifname: "en0", SubruleNr: 0}, ads, []string{"ads.example"}, now)
	if ev.Rule != "ads" || ev.Action != "block" || ev.Reason != "pf: blocked by rule ads" || ev.AllowedCountries != nil {
		t.Errorf("block-rule event = %+v", ev)
	}
}

func TestMerger(t *testing.T) {
	m := newMerger(10 * time.Second)
	t0 := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	k := blockKey{netip.MustParseAddr("104.18.32.47"), 443, "en0"}
	other := blockKey{netip.MustParseAddr("104.18.32.47"), 443, "en1"}

	if !m.add(k, t0) {
		t.Fatal("first block did not open a window")
	}
	m.open(k, eventlog.Event{Host: "chatgpt.com", Reason: "r"}, t0)
	for _, d := range []time.Duration{time.Second, 3 * time.Second, 9 * time.Second} {
		if m.add(k, t0.Add(d)) {
			t.Fatalf("repeat at +%v opened a new window", d)
		}
	}
	if !m.add(other, t0.Add(time.Second)) {
		t.Fatal("another interface was merged")
	}
	m.open(other, eventlog.Event{Host: "x"}, t0.Add(time.Second))

	if got := m.flush(t0.Add(5*time.Second), false); len(got) != 0 {
		t.Fatalf("flushed before the window ended: %+v", got)
	}
	got := m.flush(t0.Add(10*time.Second), false)
	if len(got) != 1 || got[0].Count != 3 || got[0].Host != "chatgpt.com" || !got[0].Time.Equal(t0.Add(9*time.Second)) {
		t.Fatalf("summary = %+v", got)
	}
	// "other" had no repeats: its window ends silently.
	if got := m.flush(t0.Add(11*time.Second), false); len(got) != 0 {
		t.Fatalf("summary without repeats: %+v", got)
	}
	if len(m.pending) != 0 {
		t.Fatalf("pending = %v", m.pending)
	}

	// A block after the window opens a new one; an unflushed expired window
	// is summarized when the key comes back.
	if !m.add(k, t0.Add(20*time.Second)) {
		t.Fatal("block after the window was merged")
	}
	m.open(k, eventlog.Event{Host: "chatgpt.com"}, t0.Add(20*time.Second))
	m.add(k, t0.Add(21*time.Second))
	if !m.add(k, t0.Add(31*time.Second)) {
		t.Fatal("expired window absorbed a block")
	}
	m.open(k, eventlog.Event{Host: "chatgpt.com"}, t0.Add(31*time.Second))
	m.add(k, t0.Add(32*time.Second))
	got = m.flush(t0.Add(33*time.Second), true)
	if len(got) != 2 || got[0].Count != 1 || got[1].Count != 1 || !got[0].Time.Before(got[1].Time) {
		t.Fatalf("flush all = %+v", got)
	}
}

func TestHandlePflog(t *testing.T) {
	cfg := testConfig(t)
	events, err := eventlog.Open(filepath.Join(t.TempDir(), "events.jsonl"), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	eng := policy.New(cfg, &fakeProber{}, nil, events, discard)
	eng.ProcessLookup = nil
	eng.DNS().Add("chatgpt.com", []netip.Addr{netip.MustParseAddr("104.18.32.47")}, time.Hour)
	s := newSession(New(Options{Engine: eng, Logger: discard}), hooks{})
	s.view.Store(testView(t))

	ip := ipv4Packet(6, "192.168.1.10", "104.18.32.47", tcpSegment(50000, 443), 0, 0)
	h := pflogHdr{AF: afInet, Action: pfDrop, Ifname: "en0", Ruleset: "netgate", SubruleNr: 1, PID: noPID, Dir: pfOut}
	m := newMerger(mergeWindow)
	t0 := time.Now()
	for i := range 3 {
		s.handlePflog(pflogRecord(h, ip), t0.Add(time.Duration(i)*time.Second), m)
	}
	ignored := []pflogHdr{h, h, h}
	ignored[0].Ruleset = "250.Applicatio" // another anchor's log rule
	ignored[1].Action = 0                 // pass
	ignored[2].Dir = 1                    // inbound
	for _, ih := range ignored {
		s.handlePflog(pflogRecord(ih, ipv4Packet(6, "192.168.1.10", "203.0.113.9", tcpSegment(1, 2), 0, 0)), t0, m)
	}

	got := events.Recent(10)
	if len(got) != 1 || got[0].Host != "chatgpt.com" || got[0].Rule != "ai" || got[0].Backend != "pf" || got[0].Count != 0 {
		t.Fatalf("recorded events = %+v", got)
	}
	if !strings.HasPrefix(got[0].Reason, "pf: rule ai: interface en0 (RU) not allowed") {
		t.Errorf("reason = %q", got[0].Reason)
	}
	sum := m.flush(t0.Add(mergeWindow), false)
	if len(sum) != 1 || sum[0].Count != 2 || sum[0].DestIP != "104.18.32.47" {
		t.Fatalf("summary = %+v", sum)
	}
}
