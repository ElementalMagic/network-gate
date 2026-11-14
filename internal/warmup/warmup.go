// Package warmup resolves the domains named in rules ahead of time, so the
// addresses programs connect to are already known as "chatgpt.com" when the
// first packet arrives. Besides the system resolver it asks public
// DNS-over-HTTPS resolvers directly: a browser that does its own DoH gets
// those answers, which can differ from the system resolver's (VPN fake-IP
// DNS, other CDN node), and netgate never sees the browser's encrypted lookup.
package warmup

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"netgate/internal/config"
	"netgate/internal/dnsmap"
	"netgate/internal/packet"
)

// DefaultDoH are the resolvers browsers most often upgrade to.
var DefaultDoH = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/dns-query",
}

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Warmer struct {
	Config   func() *config.Config
	DNS      *dnsmap.Map
	Resolver Resolver
	DoH      []string     // nil = DefaultDoH
	Client   *http.Client // nil = direct client with a 5s timeout
	Logger   *slog.Logger

	kick chan struct{}
	once sync.Once
}

func (w *Warmer) init() {
	w.once.Do(func() {
		w.kick = make(chan struct{}, 1)
		if w.DoH == nil {
			w.DoH = DefaultDoH
		}
		if w.Client == nil {
			w.Client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}}
		}
		if w.Logger == nil {
			w.Logger = slog.Default()
		}
	})
}

// Kick requests an immediate refresh (e.g. after a config reload).
func (w *Warmer) Kick() {
	w.init()
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// Run refreshes at start, on Kick and every firewall.resolve_interval.
func (w *Warmer) Run(ctx context.Context) {
	w.init()
	for {
		interval := time.Duration(w.Config().Firewall.ResolveInterval)
		if interval <= 0 {
			interval = 5 * time.Minute
		}
		w.Once(ctx, 2*interval)
		select {
		case <-ctx.Done():
			return
		case <-w.kick:
		case <-time.After(interval):
		}
	}
}

// Once resolves every watched domain and records the answers with ttl.
func (w *Warmer) Once(ctx context.Context, ttl time.Duration) {
	w.init()
	domains := Domains(w.Config())
	if len(domains) == 0 {
		return
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	learned := 0
	for _, d := range domains {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			n := 0
			if ips, err := w.Resolver.LookupNetIP(lctx, "ip", d); err == nil {
				w.DNS.Add(d, ips, ttl)
				n += len(ips)
			}
			for _, url := range w.DoH {
				for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
					answers, err := w.doh(lctx, url, d, qt)
					if err != nil {
						w.Logger.Debug("warmup: DoH lookup failed", "resolver", url, "domain", d, "err", err)
						continue
					}
					for _, a := range answers {
						w.DNS.Add(a.Name, a.IPs, ttl)
						n += len(a.IPs)
					}
				}
			}
			mu.Lock()
			learned += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	w.Logger.Debug("warmup: watched domains resolved", "domains", len(domains), "answers", learned)
}

// doh performs one RFC 8484 GET query.
func (w *Warmer) doh(ctx context.Context, url, domain string, qt dnsmessage.Type) ([]packet.Answer, error) {
	name, err := dnsmessage.NewName(domain + ".")
	if err != nil {
		return nil, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: name, Type: qt, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	q, err := b.Finish()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"?dns="+base64.RawURLEncoding.EncodeToString(q), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := w.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	msg, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return packet.ParseDNSResponse(msg)
}

// Domains lists the resolvable domains of all rules: "example.com" entries
// and, because sites usually live there, "www.example.com". "*.x" entries
// cannot be resolved ahead of time.
func Domains(cfg *config.Config) []string {
	var out []string
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if r.Matcher == nil {
			continue
		}
		withSubs, _ := r.Matcher.Domains()
		for _, d := range withSubs {
			out = append(out, d)
			if !strings.HasPrefix(d, "www.") {
				out = append(out, "www."+d)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
