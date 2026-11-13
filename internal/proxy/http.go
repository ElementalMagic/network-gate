package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Hop-by-hop headers (RFC 9110 section 7.6.1), removed when forwarding.
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// serveHTTP handles HTTP proxy requests on the client connection: a CONNECT
// tunnel, or a sequence of keep-alive absolute-form requests.
func (h *session) serveHTTP() {
	for {
		h.conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
		req, err := http.ReadRequest(h.br)
		if err != nil {
			var ne net.Error
			if !errors.Is(err, io.EOF) && !errors.As(err, &ne) {
				h.log.Debug("proxy: malformed HTTP request", "err", err)
				h.respond(nil, http.StatusBadRequest, "", "netgate: malformed request\n", true)
			}
			return
		}
		h.conn.SetReadDeadline(time.Time{})
		if req.Method == http.MethodConnect {
			h.serveConnect(req)
			return
		}
		if !h.serveForward(req) {
			return
		}
	}
}

func (h *session) serveConnect(req *http.Request) {
	host, port, err := splitHostPort(req.URL.Host, 0)
	if err != nil {
		h.respond(req, http.StatusBadRequest, "", "netgate: bad CONNECT target: "+err.Error()+"\n", true)
		return
	}
	d := h.decide("connect", host, port)
	if !d.Allow {
		reason := blockReason(d.Reason)
		h.respond(req, http.StatusForbidden, reason, "netgate: blocked: "+reason+"\n", true)
		return
	}
	up, err := h.dial(d.Targets, port)
	if err != nil {
		h.log.Debug("proxy: dial failed", "host", host, "port", port, "err", err)
		reason := dialReason(err)
		h.respond(req, http.StatusBadGateway, reason, "netgate: "+reason+"\n", true)
		return
	}
	defer closeOnCancel(h.ctx, up)()
	if _, err := io.WriteString(h.conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		h.log.Debug("proxy: write CONNECT reply", "err", err)
		return
	}
	h.tunnel(up)
}

// serveForward proxies one absolute-form request and reports whether the
// client connection can be reused for another request.
func (h *session) serveForward(req *http.Request) bool {
	// req.Body is deliberately not closed on error paths: closing drains it
	// from the client, and the connection is dropped anyway when a body is left.
	if !req.URL.IsAbs() {
		h.respond(req, http.StatusBadRequest, "", "netgate: this is a proxy\n", true)
		return false
	}
	if req.URL.Scheme != "http" {
		h.respond(req, http.StatusBadRequest, "", "netgate: unsupported scheme "+strconv.Quote(req.URL.Scheme)+"\n", true)
		return false
	}
	authority := req.URL.Host
	if authority == "" {
		authority = req.Host
	}
	host, port, err := splitHostPort(authority, 80)
	if err != nil {
		h.respond(req, http.StatusBadRequest, "", "netgate: bad host: "+err.Error()+"\n", true)
		return false
	}

	// After an error response the connection stays usable only if no
	// unread request body is left on it.
	reusable := !req.Close && req.Body == http.NoBody
	d := h.decide("http", host, port)
	if !d.Allow {
		reason := blockReason(d.Reason)
		return h.respond(req, http.StatusForbidden, reason, "netgate: blocked: "+reason+"\n", !reusable) == nil && reusable
	}
	up, err := h.dial(d.Targets, port)
	if err != nil {
		h.log.Debug("proxy: dial failed", "host", host, "port", port, "err", err)
		reason := dialReason(err)
		return h.respond(req, http.StatusBadGateway, reason, "netgate: "+reason+"\n", !reusable) == nil && reusable
	}
	return h.roundTrip(req, up)
}

// roundTrip sends req to up in origin-form and copies the response back to the
// client, switching to a raw relay if the request upgrades the protocol. It
// always closes up and reports whether the client connection can be reused.
func (h *session) roundTrip(req *http.Request, up net.Conn) bool {
	defer closeOnCancel(h.ctx, up)()

	clientClose := req.Close
	upgrade := upgradeType(req.Header)
	removeHopHeaders(req.Header)
	if upgrade != "" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", upgrade)
	}
	req.Close = upgrade == "" // makes Request.Write send "Connection: close"
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", "") // keep net/http from adding its own
	}

	// Write concurrently with reading the response: the upstream may answer
	// early or send "100 Continue" before the client sends the body.
	written := make(chan error, 1)
	go func() {
		err := req.Write(up)
		if err != nil {
			up.Close() // unblock the response read
		}
		written <- err
	}()
	// waitWrite stops the writer if it is still reading the request body from
	// the client and returns its result.
	waitWrite := func() error {
		up.Close()
		h.conn.SetReadDeadline(time.Now())
		return <-written
	}

	ubr := bufio.NewReader(up)
	resp, err := h.readResponse(ubr, req)
	if err != nil {
		h.log.Debug("proxy: read upstream response", "err", err)
		h.respond(req, http.StatusBadGateway, "bad upstream response", "netgate: bad upstream response\n", true)
		waitWrite()
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusSwitchingProtocols {
		if upgrade == "" {
			h.respond(req, http.StatusBadGateway, "unexpected 101 response", "netgate: unexpected 101 response\n", true)
			waitWrite()
			return false
		}
		if err := <-written; err != nil {
			h.log.Debug("proxy: write upgrade request", "err", err)
			return false
		}
		respUpgrade := resp.Header.Get("Upgrade")
		removeHopHeaders(resp.Header)
		resp.Header.Set("Connection", "Upgrade")
		resp.Header.Set("Upgrade", respUpgrade)
		if err := resp.Write(h.conn); err != nil {
			h.log.Debug("proxy: write upgrade response", "err", err)
			return false
		}
		if err := flushBuffered(h.conn, ubr); err != nil {
			h.log.Debug("proxy: forward buffered upstream data", "err", err)
			return false
		}
		h.tunnel(up)
		return false
	}

	// The upstream connection is single-use; whether the client connection
	// stays open is decided here, not by the upstream's Connection header.
	removeHopHeaders(resp.Header)
	resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
	unknownLength := resp.ContentLength < 0 && len(resp.TransferEncoding) == 0
	resp.Close = clientClose || unknownLength
	keep := !resp.Close
	if err := resp.Write(h.conn); err != nil {
		h.log.Debug("proxy: write response", "err", err)
		keep = false
	}
	if err := waitWrite(); err != nil {
		keep = false
	}
	return keep
}

// readResponse reads the final upstream response, passing interim 1xx
// responses (other than 101) through to the client.
func (h *session) readResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		if err := resp.Write(h.conn); err != nil {
			return nil, err
		}
	}
}

// respond writes a plain-text response generated by the proxy itself. reason,
// if set, goes into the X-NetGate-Reason header. req may be nil.
func (h *session) respond(req *http.Request, code int, reason, body string, close bool) error {
	resp := &http.Response{
		StatusCode:    code,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Request:       req,
		Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         close,
	}
	if reason != "" {
		resp.Header["X-NetGate-Reason"] = []string{reason} // keep exact casing
	}
	err := resp.Write(h.conn)
	if err != nil {
		h.log.Debug("proxy: write response", "status", code, "err", err)
	}
	return err
}

func blockReason(reason string) string {
	if reason == "" {
		return "policy"
	}
	return reason
}

func dialReason(err error) string {
	return "dial failed: " + strings.ReplaceAll(err.Error(), "\n", "; ")
}

// splitHostPort splits an authority ("host", "host:port", "[v6]:port"). A
// missing port defaults to defPort; defPort 0 makes the port mandatory.
func splitHostPort(authority string, defPort uint16) (string, uint16, error) {
	u := url.URL{Host: authority}
	host, ps := u.Hostname(), u.Port()
	if host == "" {
		return "", 0, fmt.Errorf("missing host in %q", authority)
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil {
			return "", 0, fmt.Errorf("invalid host in %q", authority)
		}
	}
	port := defPort
	if ps != "" {
		p, err := strconv.ParseUint(ps, 10, 16)
		if err != nil {
			return "", 0, fmt.Errorf("invalid port in %q", authority)
		}
		port = uint16(p)
	}
	if port == 0 {
		return "", 0, fmt.Errorf("missing or zero port in %q", authority)
	}
	return host, port, nil
}

// upgradeType returns the requested protocol if h asks for an upgrade.
func upgradeType(h http.Header) string {
	for _, v := range h.Values("Connection") {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(textproto.TrimString(tok), "upgrade") {
				return h.Get("Upgrade")
			}
		}
	}
	return ""
}

// removeHopHeaders deletes hop-by-hop headers, including any listed in
// Connection.
func removeHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for tok := range strings.SplitSeq(v, ",") {
			if tok = textproto.TrimString(tok); tok != "" {
				h.Del(tok)
			}
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}
