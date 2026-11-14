package webui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"netgate/internal/backend"
	"netgate/internal/config"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

// keepaliveInterval is how often the event stream sends a comment so proxies
// and the browser keep the connection open.
var keepaliveInterval = 15 * time.Second

const (
	defaultEventLimit = 200
	maxEventLimit     = 1000
	maxDNSItems       = 200
	checkTimeout      = 20 * time.Second
)

type apiError struct {
	Error  string   `json:"error"`
	Errors []string `json:"errors,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, apiError{Error: msg})
}

// decodeError answers a body that could not be decoded.
func decodeError(w http.ResponseWriter, err error) {
	if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
		writeError(w, http.StatusRequestEntityTooLarge, "слишком большой запрос")
		return
	}
	msg := "некорректный JSON: " + err.Error()
	writeJSON(w, http.StatusBadRequest, apiError{Error: msg, Errors: []string{msg}})
}

type statusResponse struct {
	Version           string            `json:"version"`
	Time              string            `json:"time"`
	ConfigPath        string            `json:"config_path"`
	Listen            string            `json:"listen"`
	UIListen          string            `json:"ui_listen"`
	Source            *egress.Info      `json:"source"`
	Interfaces        []egress.Info     `json:"interfaces"`
	Backends          []backend.Status  `json:"backends"`
	ExpectedCountries []string          `json:"expected_countries"`
	DefaultAction     string            `json:"default_action"`
	OnUnknownCountry  string            `json:"on_unknown_country"`
	GeoStrict         bool              `json:"geo_strict"`
	GeoPrefer         string            `json:"geo_prefer"`
	RuleCount         int               `json:"rule_count"`
	EventsEnabled     bool              `json:"events_enabled"`
	Pause             policy.PauseState `json:"pause"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.d.Engine.Config()
	st := statusResponse{
		Version:           s.d.Version,
		Time:              time.Now().Format(time.RFC3339),
		ConfigPath:        cfg.Path,
		Listen:            cfg.Listen,
		UIListen:          cfg.UI.Listen,
		Interfaces:        []egress.Info{},
		Backends:          []backend.Status{},
		ExpectedCountries: append([]string{}, cfg.ExpectedCountries...),
		DefaultAction:     cfg.DefaultAction,
		OnUnknownCountry:  cfg.OnUnknownCountry,
		GeoStrict:         cfg.Geo.Strict,
		GeoPrefer:         cfg.Geo.Prefer,
		RuleCount:         len(cfg.Rules),
		EventsEnabled:     s.d.Events != nil,
		Pause:             s.d.Engine.PauseState(),
	}
	if s.d.Prober != nil {
		if src, ok := s.d.Prober.SourceCached(); ok {
			st.Source = &src
		}
		st.Interfaces = append(st.Interfaces, s.d.Prober.Snapshot()...)
	}
	if s.d.Backends != nil {
		st.Backends = append(st.Backends, s.d.Backends()...)
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.d.Engine.Config())
}

// handlePutConfig replaces the whole configuration: validate, save to the
// config file, then apply. The daemon's file watcher reloads the same file
// a moment later, which is harmless.
func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	var cfg config.Config
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		decodeError(w, err)
		return
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		decodeError(w, errors.New("лишние данные после объекта"))
		return
	}
	path := s.d.Engine.Config().Path
	if path == "" {
		writeError(w, http.StatusInternalServerError, "неизвестно, в какой файл сохранять конфигурацию")
		return
	}
	if err := cfg.Finalize(path); err != nil {
		var lines []string
		for l := range strings.SplitSeq(err.Error(), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error(), Errors: lines})
		return
	}
	fillZeroDurations(&cfg)
	if err := cfg.Save(); err != nil {
		s.log.Error("web UI: saving config failed", "path", path, "err", err)
		writeError(w, http.StatusInternalServerError, "не удалось сохранить конфигурацию: "+err.Error())
		return
	}
	s.d.Engine.Update(&cfg)
	s.log.Info("config saved from the web UI", "path", path, "rules", len(cfg.Rules))
	writeJSON(w, http.StatusOK, &cfg)
}

// fillZeroDurations writes the egress defaults (see egress.New) in place of
// unset durations: config.Save writes a zero Duration as "", which
// config.Load then rejects, so the daemon could not reload or restart.
func fillZeroDurations(c *config.Config) {
	for _, d := range []struct {
		v   *config.Duration
		def time.Duration
	}{
		{&c.Egress.CacheTTL, 2 * time.Minute},
		{&c.Egress.FailTTL, 10 * time.Second},
		{&c.Egress.ProbeTimeout, 5 * time.Second},
		{&c.Firewall.ResolveInterval, 5 * time.Minute},
	} {
		if *d.v == 0 {
			*d.v = config.Duration(d.def)
		}
	}
}

// handleEvents returns recent events, newest first; ?before= pages back.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := defaultEventLimit
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "limit: нужно целое число")
			return
		}
		limit = min(max(n, 1), maxEventLimit)
	}
	var before time.Time
	if v := q.Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "before: нужно время в формате RFC 3339")
			return
		}
		before = t
	}
	out := []eventlog.Event{}
	switch {
	case s.d.Events == nil:
	case before.IsZero():
		out = append(out, s.d.Events.Recent(limit)...)
	default:
		for _, ev := range s.d.Events.Recent(0) {
			if ev.Time.Before(before) {
				if out = append(out, ev); len(out) == limit {
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleStream sends new events as Server-Sent Events until the client
// disconnects or the server shuts down.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	var events <-chan eventlog.Event // nil (never ready) without an event log
	if s.d.Events != nil {
		ch, cancel := s.d.Events.Subscribe()
		defer cancel()
		events = ch
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	io.WriteString(w, "retry: 3000\n: connected\n\n")
	if rc.Flush() != nil {
		return
	}
	tick := time.NewTicker(keepaliveInterval)
	defer tick.Stop()
	var buf bytes.Buffer
	for {
		buf.Reset()
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			buf.WriteString(": ping\n\n")
		case ev := <-events:
			b, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			buf.WriteString("data: ")
			buf.Write(b)
			buf.WriteString("\n\n")
		}
		if _, err := w.Write(buf.Bytes()); err != nil || rc.Flush() != nil {
			return
		}
	}
}

// handleCheck evaluates a destination like a real connection would, without
// connecting and without writing to the event log.
// handlePause pauses protection: {"minutes": 15}; 0 or absent = until resumed.
func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		decodeError(w, err)
		return
	}
	if req.Minutes < 0 || req.Minutes > 7*24*60 {
		writeError(w, http.StatusBadRequest, "пауза — от 1 минуты до 7 дней, или 0 — до возобновления")
		return
	}
	s.d.Engine.Pause(time.Duration(req.Minutes) * time.Minute)
	writeJSON(w, http.StatusOK, s.d.Engine.PauseState())
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	s.d.Engine.Resume()
	writeJSON(w, http.StatusOK, s.d.Engine.PauseState())
}

type programsResponse struct {
	Time     string             `json:"time"`
	Programs []procinfo.Program `json:"programs"`
}

// handlePrograms lists running programs for the rule editor's picker.
func (s *Server) handlePrograms(w http.ResponseWriter, r *http.Request) {
	if s.d.Programs == nil {
		writeError(w, http.StatusNotImplemented, "список запущенных программ на этой системе недоступен")
		return
	}
	list, err := s.d.Programs()
	if err != nil {
		s.log.Warn("listing programs failed", "err", err)
		writeError(w, http.StatusInternalServerError, "не удалось получить список программ: "+err.Error())
		return
	}
	if list == nil {
		list = []procinfo.Program{}
	}
	writeJSON(w, http.StatusOK, programsResponse{Time: time.Now().UTC().Format(time.RFC3339), Programs: list})
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		decodeError(w, err)
		return
	}
	host, port, err := parseTarget(req.Host, req.Port)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), checkTimeout)
	defer cancel()
	res := s.d.Engine.Evaluate(ctx, policy.Request{Backend: "check", Proto: "check", Host: host, Port: port})
	writeJSON(w, http.StatusOK, res)
}

// parseTarget accepts "host", "host:port", "[v6]:port", a bare IPv6 address
// or a pasted URL. An explicit port wins over one embedded in host.
func parseTarget(host string, port int) (string, uint16, error) {
	host = strings.TrimSpace(host)
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
			if port == 0 && u.Port() == "" && u.Scheme == "http" {
				port = 80
			}
		}
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if port == 0 {
			n, err := strconv.Atoi(p)
			if err != nil {
				return "", 0, errors.New("неверный порт: " + p)
			}
			if port = n; port == 0 {
				return "", 0, errors.New("порт должен быть от 1 до 65535")
			}
		}
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return "", 0, errors.New("укажите адрес")
	}
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("порт должен быть от 1 до 65535")
	}
	return host, uint16(port), nil
}

type dnsItem struct {
	Domain string   `json:"domain"`
	IPs    []string `json:"ips"`
}

// handleDNS lists learned domain → address mappings matching ?q= (a
// substring of the domain or of any address).
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	items := []dnsItem{}
	for domain, addrs := range s.d.Engine.DNS().Domains() {
		slices.SortFunc(addrs, netip.Addr.Compare)
		ips := make([]string, len(addrs))
		for i, a := range addrs {
			ips[i] = a.String()
		}
		if q == "" || strings.Contains(domain, q) || slices.ContainsFunc(ips, func(ip string) bool { return strings.Contains(ip, q) }) {
			items = append(items, dnsItem{Domain: domain, IPs: ips})
		}
	}
	slices.SortFunc(items, func(a, b dnsItem) int { return strings.Compare(a.Domain, b.Domain) })
	total := len(items)
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": items[:min(total, maxDNSItems)]})
}

// handleAsset serves embedded CSS/JS/images; they hold no data, so no auth.
func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("path")
	if !fs.ValidPath(name) || name == "." {
		http.NotFound(w, r)
		return
	}
	b, err := fs.ReadFile(s.assets, name) // fails for directories too
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sum := sha256.Sum256(b)
	h := w.Header()
	h.Set("Content-Type", contentType(name))
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", `"`+hex.EncodeToString(sum[:12])+`"`)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
}

// contentType is explicit for the files we ship: the OS MIME table (the
// Windows registry in particular) is not reliable for .js.
func contentType(name string) string {
	switch ext := strings.ToLower(path.Ext(name)); ext {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".png":
		return "image/png"
	case ".woff2":
		return "font/woff2"
	default:
		if t := mime.TypeByExtension(ext); t != "" {
			return t
		}
		return "application/octet-stream"
	}
}
