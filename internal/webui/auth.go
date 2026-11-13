package webui

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	cookieName   = "netgate_token"
	maxBodyBytes = 1 << 20
	tokenBytes   = 32

	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)

// loadToken reads the access token from path, creating a fresh one (0600) if
// the file is missing or does not hold a valid token. An empty path yields a
// token that lives only in memory.
func loadToken(path string) (string, error) {
	if path == "" {
		return newToken()
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if t := strings.TrimSpace(string(data)); validToken(t) {
			return t, nil
		}
	case !errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("web UI token: %w", err)
	}
	t, err := newToken()
	if err != nil {
		return "", err
	}
	if err := writeToken(path, t); err != nil {
		return "", fmt.Errorf("web UI token: %w", err)
	}
	return t, nil
}

func newToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validToken(t string) bool {
	_, err := hex.DecodeString(t)
	return err == nil && len(t) == 2*tokenBytes
}

// writeToken replaces path atomically with a 0600 file.
func writeToken(path, token string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".netgate-token-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Explicit in case of an unusual umask; on Windows only the read-only bit
	// exists and the directory's ACL applies.
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (s *Server) tokenEqual(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) == 1
}

// authorized accepts the session cookie or an "Authorization: Bearer" header.
func (s *Server) authorized(r *http.Request) bool {
	for _, c := range r.CookiesNamed(cookieName) {
		if s.tokenEqual(c.Value) {
			return true
		}
	}
	if a := r.Header.Get("Authorization"); len(a) > len("Bearer ") && strings.EqualFold(a[:len("Bearer ")], "Bearer ") {
		return s.tokenEqual(strings.TrimSpace(a[len("Bearer "):]))
	}
	return false
}

// guardHost sets the security headers on every response and rejects requests
// whose Host is not a loopback name with our port: a DNS-rebinding page would
// arrive with its own domain in Host.
func (s *Server) guardHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !allowedHost(r) {
			s.log.Debug("web UI: rejected request with foreign Host", "host", r.Host, "remote", r.RemoteAddr)
			http.Error(w, "403: панель netgate открывается только по адресу 127.0.0.1, localhost или [::1]", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func allowedHost(r *http.Request) bool {
	host := strings.ToLower(r.Host)
	port := ""
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if _, p, err := net.SplitHostPort(a.String()); err == nil {
			port = p
		}
	}
	if port == "" {
		// Not served by net/http (e.g. a ResponseRecorder): take the port
		// from Host, still insisting on a loopback name.
		i := strings.LastIndexByte(host, ':')
		if i < 0 || i == len(host)-1 || strings.Trim(host[i+1:], "0123456789") != "" {
			return false
		}
		port = host[i+1:]
	}
	switch host {
	case "127.0.0.1:" + port, "localhost:" + port, "[::1]:" + port:
		return true
	}
	return false
}

// guardAPI requires the token on every API call and, for state-changing
// methods, a JSON body from our own origin: a cross-site form or fetch cannot
// produce that without a CORS preflight, which we never answer.
func (s *Server) guardAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.authorized(r) {
			writeError(w, http.StatusUnauthorized, "нужна авторизация: откройте ссылку, которую печатает netgate run или netgate ui")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				writeError(w, http.StatusForbidden, "запрос с другого сайта отклонён")
				return
			}
			if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, "http://"+r.Host) {
				writeError(w, http.StatusForbidden, "запрос с чужого источника отклонён: "+o)
				return
			}
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "нужен Content-Type: application/json")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// handleRoot logs in via ?token=, then serves the app or the login hint.
func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if q := r.URL.Query(); q.Has("token") {
		if !s.tokenEqual(q.Get("token")) {
			s.servePage(w, "login.html", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: cookieName, Value: s.token, Path: "/", MaxAge: 365 * 24 * 3600,
			HttpOnly: true, SameSite: http.SameSiteStrictMode,
		})
		// Drop the token from the address bar and history.
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s.authorized(r) {
		s.servePage(w, "index.html", http.StatusOK)
	} else {
		s.servePage(w, "login.html", http.StatusUnauthorized)
	}
}

func (s *Server) servePage(w http.ResponseWriter, name string, status int) {
	b, err := fs.ReadFile(s.assets, name)
	if err != nil {
		s.log.Error("web UI: missing embedded page", "name", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(b)
}
