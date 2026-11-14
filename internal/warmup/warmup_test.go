package warmup

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"netgate/internal/config"
	"netgate/internal/dnsmap"
)

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return f[host], nil
}

// A browser doing its own DoH gets real addresses while the system resolver
// (behind a fake-IP VPN) returns 198.18.x.x: both must end up in the map.
func TestOnceLearnsSystemAndDoHAnswers(t *testing.T) {
	doh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		if err != nil || r.Header.Get("Accept") != "application/dns-message" {
			http.Error(w, "bad request", 400)
			return
		}
		var p dnsmessage.Parser
		if _, err := p.Start(raw); err != nil {
			http.Error(w, "bad query", 400)
			return
		}
		q, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, RCode: dnsmessage.RCodeSuccess})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		if q.Type == dnsmessage.TypeA && q.Name.String() == "chatgpt.com." {
			_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60},
				dnsmessage.AResource{A: [4]byte{104, 18, 32, 47}})
		}
		msg, _ := b.Finish()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(msg)
	}))
	defer doh.Close()

	path := filepath.Join(t.TempDir(), "netgate.yaml")
	os.WriteFile(path, []byte("expected_countries: [NL]\nrules:\n  - name: ai\n    match: [chatgpt.com, \"*.openai.com\", 1.2.3.0/24]\n"), 0o644)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := Domains(cfg); len(got) != 2 || got[0] != "chatgpt.com" || got[1] != "www.chatgpt.com" {
		t.Fatalf("Domains = %v", got)
	}

	m := dnsmap.New()
	w := &Warmer{
		Config:   func() *config.Config { return cfg },
		DNS:      m,
		Resolver: fakeResolver{"chatgpt.com": {netip.MustParseAddr("198.18.0.7")}},
		DoH:      []string{doh.URL},
		Client:   doh.Client(),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	w.Once(context.Background(), time.Hour)
	for _, ip := range []string{"198.18.0.7", "104.18.32.47"} {
		if hosts := m.Hosts(netip.MustParseAddr(ip)); len(hosts) == 0 || hosts[0] != "chatgpt.com" {
			t.Errorf("%s → %v, want chatgpt.com", ip, hosts)
		}
	}
}
