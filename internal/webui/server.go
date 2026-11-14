// Package webui serves netgate's local web interface: live status, rule and
// settings editor, the event log and ad-hoc destination checks.
//
// The daemon runs as root and the UI edits firewall rules, so every request is
// checked against DNS rebinding (Host header), CSRF (Origin, Content-Type,
// SameSite cookie) and requires a random access token.
package webui

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"netgate/internal/backend"
	"netgate/internal/egress"
	"netgate/internal/eventlog"
	"netgate/internal/policy"
	"netgate/internal/procinfo"
)

//go:embed static
var staticFS embed.FS

// Prober is the part of *egress.Prober the status page needs.
type Prober interface {
	Snapshot() []egress.Info
	SourceCached() (egress.Info, bool)
}

type Deps struct {
	Engine    *policy.Engine
	Events    *eventlog.Writer // nil: empty log, the live stream only keeps alive
	Prober    Prober           // nil: no interface information
	Backends  func() []backend.Status
	Logger    *slog.Logger // nil = slog.Default()
	TokenFile string       // access token persisted here (created with 0600 if missing)
	Version   string
	// Programs lists running programs for the rule editor's picker; nil
	// where the system cannot list them.
	Programs func() ([]procinfo.Program, error)
}

type Server struct {
	d       Deps
	log     *slog.Logger
	token   string
	assets  fs.FS
	handler http.Handler

	cfgMu sync.Mutex // serializes PUT /api/config
}

func New(d Deps) (*Server, error) {
	if d.Engine == nil {
		return nil, errors.New("webui: Engine is required")
	}
	s := &Server{d: d, log: d.Logger}
	if s.log == nil {
		s.log = slog.Default()
	}
	var err error
	if s.token, err = loadToken(d.TokenFile); err != nil {
		return nil, err
	}
	if s.assets, err = fs.Sub(staticFS, "static"); err != nil {
		return nil, err
	}
	s.handler = s.routes()
	return s, nil
}

// Handler returns the complete UI: pages, static assets and the JSON API.
func (s *Server) Handler() http.Handler { return s.handler }

// Serve serves the UI on ln until ctx is cancelled, then shuts down
// gracefully and returns nil.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// Request contexts derive from ctx, so long-lived event streams end
		// on cancellation and Shutdown does not have to wait for them.
		BaseContext: func(net.Listener) context.Context { return ctx },
		ErrorLog:    slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		s.log.Warn("web UI shutdown timed out, closing connections", "err", err)
		srv.Close()
	}
	if err := <-served; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// LoginURL returns the link that logs a browser in, e.g.
// "http://127.0.0.1:8900/?token=…". A wildcard listen address is replaced by
// 127.0.0.1, the only kind of host the UI accepts.
func (s *Server) LoginURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		host, port = listenAddr, ""
	}
	if ip, err := netip.ParseAddr(host); host == "" || (err == nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	hostport := host
	if port != "" {
		hostport = net.JoinHostPort(host, port)
	} else if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() {
		hostport = "[" + host + "]"
	}
	return "http://" + hostport + "/?token=" + s.token
}

func (s *Server) routes() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/status", s.handleStatus)
	api.HandleFunc("GET /api/config", s.handleGetConfig)
	api.HandleFunc("PUT /api/config", s.handlePutConfig)
	api.HandleFunc("GET /api/events", s.handleEvents)
	api.HandleFunc("GET /api/events/stream", s.handleStream)
	api.HandleFunc("POST /api/check", s.handleCheck)
	api.HandleFunc("GET /api/dns", s.handleDNS)
	api.HandleFunc("POST /api/pause", s.handlePause)
	api.HandleFunc("POST /api/resume", s.handleResume)
	api.HandleFunc("GET /api/programs", s.handlePrograms)
	// Method-less patterns catch the remaining methods of known endpoints
	// (405); anything else under /api/ is 404. Both answer in JSON.
	for _, p := range []string{"/api/status", "/api/config", "/api/events", "/api/events/stream", "/api/check", "/api/dns", "/api/pause", "/api/resume", "/api/programs"} {
		api.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusMethodNotAllowed, "метод не поддерживается")
		})
	}
	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "нет такого метода API")
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleRoot)
	mux.HandleFunc("GET /assets/{path...}", s.handleAsset)
	mux.Handle("/api/", s.guardAPI(api))
	mux.HandleFunc("/", http.NotFound)

	return s.guardHost(mux)
}
