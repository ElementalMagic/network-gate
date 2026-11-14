package egress

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netgate/internal/geo"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeProbe counts calls per key and answers with fixed addresses, or with the
// error configured for the family.
type fakeProbe struct {
	mu      sync.Mutex
	calls   map[key]int
	fail    map[int]error
	country string
	colo    string
	pub4    netip.Addr
	pub6    netip.Addr
	block   chan struct{} // if non-nil, each probe waits for it (or ctx)
	started chan struct{} // if non-nil, signalled when a probe starts
}

func newFakeProbe() *fakeProbe {
	return &fakeProbe{
		calls:   map[key]int{},
		fail:    map[int]error{},
		country: "DE",
		pub4:    netip.MustParseAddr("198.51.100.7"),
		pub6:    netip.MustParseAddr("2001:db8:ffff::7"),
	}
}

func (f *fakeProbe) probe(ctx context.Context, k key) (echo, error) {
	f.mu.Lock()
	f.calls[k]++
	err := f.fail[k.family]
	country, colo := f.country, f.colo
	f.mu.Unlock()
	if f.started != nil {
		f.started <- struct{}{}
	}
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return echo{}, ctx.Err()
		}
	}
	if err != nil {
		return echo{}, err
	}
	pub := f.pub4
	if k.family == 6 {
		pub = f.pub6
	}
	return echo{IP: pub, Country: country, Colo: colo, Provider: "https://www.cloudflare.com/cdn-cgi/trace"}, nil
}

func (f *fakeProbe) count(iface string, family int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[ifaceKey(iface, family)]
}

func (f *fakeProbe) setFail(family int, err error) {
	f.mu.Lock()
	f.fail[family] = err
	f.mu.Unlock()
}

var (
	testLocal4 = netip.MustParseAddr("192.168.1.10")
	testLocal6 = netip.MustParseAddr("2001:db8::10")
)

func newTestProber(t *testing.T, db geo.CountryDB, fp *fakeProbe) (*Prober, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p := New(Config{
		CacheTTL: time.Minute,
		FailTTL:  10 * time.Second,
		Logger:   slog.New(slog.DiscardHandler),
	}, db)
	p.now = clk.Now
	p.probeFn = fp.probe
	p.geoFn = func(context.Context, key, netip.Addr) []Opinion {
		t.Error("geolocation services asked unexpectedly")
		return nil
	}
	p.routeFn = func(dst netip.Addr) (string, netip.Addr, error) {
		if familyOf(dst) == 4 {
			return "test0", testLocal4, nil
		}
		return "test0", testLocal6, nil
	}
	p.physicalFn = func(string) (string, error) { return "phys0", nil }
	return p, clk
}

var errBoom = errors.New("boom")

func TestVisibleCacheTTL(t *testing.T) {
	fp := newFakeProbe()
	p, clk := newTestProber(t, nil, fp)
	ctx := t.Context()
	dst := netip.MustParseAddr("1.1.1.1")

	info, err := p.Visible(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	want := Info{
		Interface: "test0", Family: 4, LocalIP: testLocal4, PublicIP: fp.pub4,
		Country: "DE", CountrySource: "provider", ProviderCountry: "DE", Provider: "https://www.cloudflare.com/cdn-cgi/trace", CheckedAt: clk.Now(),
		Opinions: []Opinion{{Source: "cloudflare.com", Country: "DE"}},
	}
	if !reflect.DeepEqual(info, want) {
		t.Fatalf("Visible = %+v, want %+v", info, want)
	}

	clk.Advance(59 * time.Second)
	if _, err := p.Visible(ctx, dst); err != nil {
		t.Fatal(err)
	}
	if n := fp.count("test0", 4); n != 1 {
		t.Fatalf("probes within TTL = %d, want 1", n)
	}

	clk.Advance(2 * time.Second)
	if _, err := p.Visible(ctx, dst); err != nil {
		t.Fatal(err)
	}
	if n := fp.count("test0", 4); n != 2 {
		t.Fatalf("probes after TTL = %d, want 2", n)
	}
}

func TestVisibleFailTTL(t *testing.T) {
	fp := newFakeProbe()
	fp.setFail(4, errBoom)
	p, clk := newTestProber(t, nil, fp)
	ctx := t.Context()
	dst := netip.MustParseAddr("1.1.1.1")

	for range 2 {
		if _, err := p.Visible(ctx, dst); !errors.Is(err, errBoom) {
			t.Fatalf("Visible err = %v, want %v", err, errBoom)
		}
	}
	if n := fp.count("test0", 4); n != 1 {
		t.Fatalf("probes within FailTTL = %d, want 1", n)
	}
	if got := p.Snapshot(); len(got) != 0 {
		t.Fatalf("Snapshot includes failures: %+v", got)
	}

	fp.setFail(4, nil)
	clk.Advance(11 * time.Second)
	if _, err := p.Visible(ctx, dst); err != nil {
		t.Fatalf("Visible after FailTTL: %v", err)
	}
	if n := fp.count("test0", 4); n != 2 {
		t.Fatalf("probes after FailTTL = %d, want 2", n)
	}
}

func TestVisibleFamily(t *testing.T) {
	fp := newFakeProbe()
	p, _ := newTestProber(t, nil, fp)
	ctx := t.Context()

	info, err := p.Visible(ctx, netip.MustParseAddr("::ffff:1.2.3.4"))
	if err != nil || info.Family != 4 {
		t.Fatalf("IPv4-mapped: info=%+v err=%v, want family 4", info, err)
	}
	info, err = p.Visible(ctx, netip.MustParseAddr("2606:4700::1111"))
	if err != nil || info.Family != 6 || info.PublicIP != fp.pub6 || info.LocalIP != testLocal6 {
		t.Fatalf("IPv6: info=%+v err=%v", info, err)
	}
	if fp.count("test0", 4) != 1 || fp.count("test0", 6) != 1 {
		t.Fatalf("calls = %v", fp.calls)
	}
	if _, err := p.Visible(ctx, netip.Addr{}); err == nil {
		t.Fatal("Visible(invalid) succeeded")
	}
}

func TestVisibleIPv6FallsBackToIPv4(t *testing.T) {
	fp := newFakeProbe()
	fp.setFail(6, errBoom)
	p, _ := newTestProber(t, nil, fp)
	ctx := t.Context()
	dst := netip.MustParseAddr("2606:4700::1111")

	for range 2 {
		info, err := p.Visible(ctx, dst)
		if err != nil {
			t.Fatal(err)
		}
		if info.Family != 4 || info.PublicIP != fp.pub4 {
			t.Fatalf("fallback info = %+v, want IPv4 identity", info)
		}
	}
	if fp.count("test0", 6) != 1 || fp.count("test0", 4) != 1 {
		t.Fatalf("calls = %v, want one per family", fp.calls)
	}

	fp2 := newFakeProbe()
	fp2.setFail(6, errBoom)
	fp2.setFail(4, errors.New("v4 down"))
	p2, _ := newTestProber(t, nil, fp2)
	_, err := p2.Visible(ctx, dst)
	if !errors.Is(err, errBoom) || !strings.Contains(err.Error(), "v4 down") {
		t.Fatalf("both failing: err = %v", err)
	}
}

func TestVisibleSingleflight(t *testing.T) {
	fp := newFakeProbe()
	fp.block = make(chan struct{})
	p, _ := newTestProber(t, nil, fp)
	ctx := t.Context()
	dst := netip.MustParseAddr("1.1.1.1")

	const n = 50
	var wg sync.WaitGroup
	results := make([]Info, n)
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { results[i], errs[i] = p.Visible(ctx, dst) })
	}
	waitFor(t, func() bool { return waiters(p, ifaceKey("test0", 4)) == n })
	close(fp.block)
	wg.Wait()

	if c := fp.count("test0", 4); c != 1 {
		t.Fatalf("probe calls = %d, want 1", c)
	}
	for i := range n {
		if errs[i] != nil || results[i].PublicIP != fp.pub4 {
			t.Fatalf("caller %d: info=%+v err=%v", i, results[i], errs[i])
		}
	}
}

func TestCancelledCallerDoesNotAffectOthers(t *testing.T) {
	fp := newFakeProbe()
	fp.block = make(chan struct{})
	p, _ := newTestProber(t, nil, fp)
	dst := netip.MustParseAddr("1.1.1.1")
	k := ifaceKey("test0", 4)

	actx, cancelA := context.WithCancel(t.Context())
	aErr := make(chan error, 1)
	go func() { _, err := p.Visible(actx, dst); aErr <- err }()
	bRes := make(chan error, 1)
	go func() { _, err := p.Visible(t.Context(), dst); bRes <- err }()
	waitFor(t, func() bool { return waiters(p, k) == 2 })

	cancelA()
	if err := <-aErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller err = %v", err)
	}
	close(fp.block)
	if err := <-bRes; err != nil {
		t.Fatalf("other caller err = %v", err)
	}
	if c := fp.count("test0", 4); c != 1 {
		t.Fatalf("probe calls = %d, want 1", c)
	}
}

func TestAbandonedProbeIsCancelledAndNotCached(t *testing.T) {
	fp := newFakeProbe()
	fp.block = make(chan struct{}) // never closed: probes end only via ctx
	fp.started = make(chan struct{}, 2)
	p, _ := newTestProber(t, nil, fp)
	dst := netip.MustParseAddr("1.1.1.1")

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := p.Visible(ctx, dst); done <- err }()
	<-fp.started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}

	// The next caller must start a fresh probe instead of seeing a cached
	// cancellation error.
	ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel2()
	_, err := p.Visible(ctx2, dst)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second caller err = %v, want its own deadline", err)
	}
	if c := fp.count("test0", 4); c != 2 {
		t.Fatalf("probe calls = %d, want 2", c)
	}
}

func TestInvalidate(t *testing.T) {
	fp := newFakeProbe()
	p, _ := newTestProber(t, nil, fp)
	ctx := t.Context()
	dst := netip.MustParseAddr("1.1.1.1")

	if _, err := p.Visible(ctx, dst); err != nil {
		t.Fatal(err)
	}
	p.Invalidate()
	if got := p.Snapshot(); len(got) != 0 {
		t.Fatalf("Snapshot after Invalidate = %+v", got)
	}
	if _, err := p.Visible(ctx, dst); err != nil {
		t.Fatal(err)
	}
	if c := fp.count("test0", 4); c != 2 {
		t.Fatalf("probe calls = %d, want 2", c)
	}
}

func TestInvalidateDuringProbeDiscardsResult(t *testing.T) {
	fp := newFakeProbe()
	fp.block = make(chan struct{})
	fp.started = make(chan struct{}, 1)
	p, _ := newTestProber(t, nil, fp)
	dst := netip.MustParseAddr("1.1.1.1")

	done := make(chan error, 1)
	go func() { _, err := p.Visible(t.Context(), dst); done <- err }()
	<-fp.started
	p.Invalidate()
	close(fp.block)
	if err := <-done; err != nil {
		t.Fatalf("in-flight caller err = %v", err)
	}
	if got := p.Snapshot(); len(got) != 0 {
		t.Fatalf("stale probe result was cached: %+v", got)
	}
}

func TestSnapshot(t *testing.T) {
	fp := newFakeProbe()
	p, clk := newTestProber(t, nil, fp)
	ctx := t.Context()
	p.routeFn = func(dst netip.Addr) (string, netip.Addr, error) {
		if dst.Is4() && dst.As4()[0] == 10 {
			return "utun4", netip.MustParseAddr("10.8.0.2"), nil
		}
		if familyOf(dst) == 4 {
			return "en0", testLocal4, nil
		}
		return "en0", testLocal6, nil
	}
	for _, d := range []string{"10.1.1.1", "2606:4700::1111", "1.1.1.1"} {
		if _, err := p.Visible(ctx, netip.MustParseAddr(d)); err != nil {
			t.Fatal(err)
		}
	}
	got := p.Snapshot()
	var keys []key
	for _, i := range got {
		keys = append(keys, ifaceKey(i.Interface, i.Family))
	}
	want := []key{ifaceKey("en0", 4), ifaceKey("en0", 6), ifaceKey("utun4", 4)}
	if len(keys) != len(want) {
		t.Fatalf("Snapshot keys = %v, want %v", keys, want)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Fatalf("Snapshot keys = %v, want %v", keys, want)
		}
	}
	clk.Advance(2 * time.Minute)
	if got := p.Snapshot(); len(got) != 0 {
		t.Fatalf("Snapshot after expiry = %+v", got)
	}
}

type fakeDB map[netip.Addr]string

func (db fakeDB) Country(ip netip.Addr) (string, bool) {
	cc, ok := db[ip]
	return cc, ok
}

func TestCountryPrecedence(t *testing.T) {
	pub := netip.MustParseAddr("198.51.100.7")
	tests := []struct {
		name        string
		db          geo.CountryDB
		providerCC  string
		wantCountry string
		wantSource  string
	}{
		{"provider wins", fakeDB{pub: "GB"}, "NL", "NL", "provider"},
		{"mmdb without provider", fakeDB{pub: "NL"}, "", "NL", "mmdb"},
		{"mmdb miss uses provider", fakeDB{}, "DE", "DE", "provider"},
		{"no db uses provider", nil, "DE", "DE", "provider"},
		{"unknown is not an error", nil, "", "", ""},
		{"mmdb miss and no provider", fakeDB{}, "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fp := newFakeProbe()
			fp.country = tt.providerCC
			p, _ := newTestProber(t, tt.db, fp)
			info, err := p.Visible(t.Context(), netip.MustParseAddr("1.1.1.1"))
			if err != nil {
				t.Fatal(err)
			}
			if info.Country != tt.wantCountry || info.CountrySource != tt.wantSource {
				t.Fatalf("country = %q/%q, want %q/%q", info.Country, info.CountrySource, tt.wantCountry, tt.wantSource)
			}
		})
	}
}

func TestCountryPreferDB(t *testing.T) {
	pub := netip.MustParseAddr("198.51.100.7")
	fp := newFakeProbe()
	fp.country = "NL"
	p, _ := newTestProber(t, fakeDB{pub: "GB"}, fp)
	p.SetPrefer(PreferDB)
	info, err := p.Visible(t.Context(), netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Country != "GB" || info.CountrySource != "mmdb" || info.ProviderCountry != "NL" || info.DBCountry != "GB" {
		t.Fatalf("info = %+v", info)
	}
}

func TestSourceAndSourceCached(t *testing.T) {
	fp := newFakeProbe()
	p, clk := newTestProber(t, nil, fp)

	if _, ok := p.SourceCached(); ok {
		t.Fatal("SourceCached before any probe")
	}
	info, err := p.Source(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if info.Interface != "phys0" || info.Family != 4 || info.PublicIP != fp.pub4 {
		t.Fatalf("Source = %+v", info)
	}
	cached, ok := p.SourceCached()
	if !ok || !reflect.DeepEqual(cached, info) {
		t.Fatalf("SourceCached = %+v, %v; want %+v", cached, ok, info)
	}
	clk.Advance(time.Minute)
	if _, ok := p.SourceCached(); ok {
		t.Fatal("SourceCached returned an expired entry")
	}
	if c := fp.count("phys0", 4); c != 1 {
		t.Fatalf("SourceCached probed: calls = %d", c)
	}

	p.physicalFn = func(string) (string, error) { return "", errBoom }
	if _, err := p.Source(t.Context()); !errors.Is(err, errBoom) {
		t.Fatalf("Source without physical interface: err = %v", err)
	}
}

func TestRun(t *testing.T) {
	fp := newFakeProbe()
	var logs syncBuffer
	p := New(Config{
		CacheTTL:      time.Hour,
		WatchInterval: 5 * time.Millisecond,
		Logger:        slog.New(slog.NewTextHandler(&logs, nil)),
	}, nil)
	p.probeFn = fp.probe
	p.physicalFn = func(string) (string, error) { return "phys0", nil }
	var fingerprint atomic.Value
	fingerprint.Store("A")
	p.fingerprint = func() (string, error) { return fingerprint.Load().(string), nil }

	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { p.Run(ctx); close(stopped) }()

	waitFor(t, func() bool { _, ok := p.SourceCached(); return ok })
	if c := fp.count("phys0", 4); c != 1 {
		t.Fatalf("initial refresh probes = %d, want 1", c)
	}

	fingerprint.Store("B")
	waitFor(t, func() bool { return fp.count("phys0", 4) == 2 })
	waitFor(t, func() bool { _, ok := p.SourceCached(); return ok })
	if !strings.Contains(logs.String(), "network change detected") {
		t.Fatalf("missing change log; logs:\n%s", logs.String())
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestRunPeriodicRefresh(t *testing.T) {
	fp := newFakeProbe()
	p := New(Config{
		CacheTTL:      30 * time.Millisecond,
		WatchInterval: time.Hour,
		Logger:        slog.New(slog.DiscardHandler),
	}, nil)
	p.probeFn = fp.probe
	p.physicalFn = func(string) (string, error) { return "phys0", nil }
	p.fingerprint = func() (string, error) { return "static", nil }

	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { p.Run(ctx); close(stopped) }()
	waitFor(t, func() bool { return fp.count("phys0", 4) >= 3 })
	cancel()
	<-stopped
}

// waiters reports how many callers wait on the in-flight probe for k.
func waiters(p *Prober, k key) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.inflight[k]; c != nil {
		return c.waiters
	}
	return 0
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(time.Millisecond)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
