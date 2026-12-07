// Package tunnel is a local plaintext door to the gateway. It listens on the loopback
// interface, takes ordinary HTTP requests from tools that cannot speak qrypton (curl,
// Postman, a browser), and carries each one to the gateway through the protected
// channel using the caller's keys.
//
// Whoever can reach the tunnel's port acts as the identity it holds, so it belongs on
// 127.0.0.1 and nowhere else.
package tunnel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/fabrianivan/qrypton-gateway/client"
)

// Modes a tunnel can use to reach the gateway.
const (
	ModeEnvelope = "envelope"
	ModeSession  = "session"
)

// Config describes a tunnel.
type Config struct {
	// Mode is ModeEnvelope or ModeSession.
	Mode string
	// MaxBody is the largest request body the tunnel accepts, in bytes.
	MaxBody int64
	// RatchetEvery makes the client take a KEM ratchet step on every Nth request of
	// a session. It only applies to session mode.
	RatchetEvery int
	// AllowRemote accepts requests addressed to a non-loopback host name. Leave it
	// off unless the tunnel deliberately listens on another interface.
	AllowRemote bool
}

// Tunnel is an http.Handler that forwards every request through a gateway.
type Tunnel struct {
	client *client.Client
	cfg    Config

	mu      sync.Mutex
	session *client.Session
}

// New creates a tunnel.
func New(c *client.Client, cfg Config) (*Tunnel, error) {
	if cfg.Mode != ModeEnvelope && cfg.Mode != ModeSession {
		return nil, errors.New("tunnel: mode must be envelope or session")
	}
	if cfg.MaxBody <= 0 {
		return nil, errors.New("tunnel: MaxBody must be positive")
	}
	return &Tunnel{client: c, cfg: cfg}, nil
}

// Close ends the tunnel's session, if it has one.
func (t *Tunnel) Close(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session != nil {
		_ = t.session.Close(ctx)
		t.session = nil
	}
}

func (t *Tunnel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The tunnel signs whatever it is handed, so it must not be reachable from a web
	// page open in a browser on the same machine.
	if fromAnotherSite(r) || (!t.cfg.AllowRemote && !loopbackHost(r.Host)) {
		fail(w, http.StatusForbidden, "cross_site_request", "the tunnel only serves requests made directly to its loopback address")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, t.cfg.MaxBody))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "body_too_large", "the request body exceeds the tunnel's limit")
		return
	}
	header := r.Header.Clone()
	for name := range header {
		if hopByHop[name] {
			header.Del(name)
		}
	}
	req := &client.Request{Method: r.Method, Path: r.URL.RequestURI(), Header: header, Body: body}

	resp, epoch, err := t.do(r.Context(), req)
	if err != nil {
		var refusal *client.GatewayError
		if errors.As(err, &refusal) {
			fail(w, http.StatusBadGateway, "gateway_refused", err.Error())
			return
		}
		fail(w, http.StatusBadGateway, "tunnel_failed", err.Error())
		return
	}

	out := w.Header()
	for name, values := range resp.Header {
		if hopByHop[name] || name == "Content-Length" {
			continue
		}
		out[name] = values
	}
	// Tell the caller how the answer travelled and who produced it.
	out.Set("X-Qgw-Tunnel-Mode", t.cfg.Mode)
	out.Set("X-Qgw-Source", resp.Source)
	if resp.Error != "" {
		out.Set("X-Qgw-Error", resp.Error)
	}
	if t.cfg.Mode == ModeSession {
		out.Set("X-Qgw-Session-Epoch", strconv.FormatUint(epoch, 10))
	}
	w.WriteHeader(resp.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(resp.Body)
	}
}

func (t *Tunnel) do(ctx context.Context, req *client.Request) (*client.Response, uint64, error) {
	if t.cfg.Mode == ModeEnvelope {
		resp, err := t.client.Do(ctx, req)
		return resp, 0, err
	}

	// A session carries one request at a time, so requests through a session-mode
	// tunnel are serialised.
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.session == nil {
		s, err := t.client.OpenSession(ctx)
		if err != nil {
			return nil, 0, err
		}
		s.RatchetEvery = t.cfg.RatchetEvery
		t.session = s
	}
	resp, err := t.session.Do(ctx, req)
	if err != nil {
		// The session is broken or the gateway dropped it. The failed request is not
		// retried, because it may already have reached the upstream; the next request
		// opens a fresh session.
		_ = t.session.Close(ctx)
		t.session = nil
		return nil, 0, err
	}
	epoch, _ := t.session.Epoch()
	return resp, epoch, nil
}

// fromAnotherSite recognises a request a browser makes on behalf of a web page from
// another origin: a cross-site form post or fetch aimed at the tunnel's port.
func fromAnotherSite(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return true
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host != r.Host {
			return true
		}
	}
	return false
}

// loopbackHost reports whether the request was addressed to a loopback name. A page
// that rebinds its own domain to 127.0.0.1 still sends that domain as the host.
func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func fail(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Qgw-Source", "tunnel")
	w.Header().Set("X-Qgw-Error", code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": strings.TrimPrefix(message, "qgw: ")})
}

var hopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}
