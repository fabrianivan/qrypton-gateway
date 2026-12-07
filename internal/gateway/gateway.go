// Package gateway implements the post-quantum reverse proxy.
//
// A client never sends a plain HTTP request to the gateway. It serialises the request,
// protects it with qrypton, and posts the ciphertext; the gateway authenticates and
// decrypts it, forwards the request to an upstream chosen by path, and returns the
// upstream's answer protected the same way. Two transports are offered:
//
//   - Envelope mode: each request and each response is a signcrypted envelope
//     (X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87). Stateless, about 6.4 kB of overhead
//     per message.
//   - Session mode: a mutually authenticated handshake opens a PQ Double Ratchet
//     session; requests and responses are ratchet frames with forward secrecy and
//     periodic KEM ratchet steps.
package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"

	"github.com/fabrianivan/qrypton-gateway/internal/config"
	"github.com/fabrianivan/qrypton-gateway/keys"
	"github.com/fabrianivan/qrypton-gateway/wire"
)

const (
	modeEnvelope = "envelope"
	modeSession  = "session"

	// recordHeadroom is the room a request record may take beyond its body: the path,
	// the headers and the JSON framing.
	recordHeadroom = 64 << 10
	// replayCapacity bounds the replay cache. When it is full the gateway refuses new
	// envelopes rather than accept one it could not recognise again.
	replayCapacity = 200_000
	sweepInterval  = 10 * time.Second
)

// Options adjusts a Gateway. The zero value is ready to use.
type Options struct {
	// Logger receives access and rejection logs. Defaults to slog.Default().
	Logger *slog.Logger
	// Now is the clock. Defaults to time.Now.
	Now func() time.Time
	// Transport carries requests to upstreams. Defaults to a direct transport that
	// ignores proxy settings from the environment.
	Transport http.RoundTripper
}

type caller struct {
	id      string
	pub     *keys.Public
	limiter *limiter
}

// Gateway is the reverse proxy. Create it with New and serve Handler.
type Gateway struct {
	cfg       *config.Config
	identity  *keys.Identity
	public    *keys.Public
	rng       *keys.RngPool
	clients   map[string]*caller
	routes    []*route
	replay    *replayCache
	sessions  *sessionStore
	preAuth   *limiter
	upstream  *http.Client
	log       *slog.Logger
	now       func() time.Time
	wireLimit int64
	stop      chan struct{}
	stopped   chan struct{}
}

// New loads the gateway identity and the registered clients, and starts the
// background sweeper. Call Close when done.
func New(cfg *config.Config, opts Options) (*Gateway, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("gateway: %w", err)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Transport == nil {
		opts.Transport = &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ExpectContinueTimeout: time.Second,
			// Bodies are passed through untouched, so content negotiation stays
			// between the client and the upstream.
			DisableCompression: true,
		}
	}

	identity, err := keys.LoadIdentity(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("gateway: %w", err)
	}
	public, err := identity.Public()
	if err != nil {
		identity.Close()
		return nil, fmt.Errorf("gateway: %w", err)
	}
	rng, err := keys.NewRngPool(0)
	if err != nil {
		identity.Close()
		return nil, fmt.Errorf("gateway: %w", err)
	}

	g := &Gateway{
		cfg:      cfg,
		identity: identity,
		public:   public,
		rng:      rng,
		clients:  make(map[string]*caller, len(cfg.Clients)),
		replay:   newReplayCache(replayCapacity),
		sessions: newSessionStore(cfg.Session.MaxSessions, cfg.Session.MaxPerClient, cfg.Session.IdleTimeout()),
		preAuth:  newLimiter(cfg.PreAuthRateLimit),
		upstream: &http.Client{
			Transport: opts.Transport,
			// A redirect is the client's to follow, through the gateway, not the gateway's.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:       opts.Logger,
		now:       opts.Now,
		wireLimit: cfg.MaxBodyBytes*4/3 + 4 + recordHeadroom + wire.EnvelopeOverhead,
		stop:      make(chan struct{}),
		stopped:   make(chan struct{}),
	}

	for _, cc := range cfg.Clients {
		pub, err := keys.LoadPublic(cc.PublicFile)
		if err != nil {
			g.release()
			return nil, fmt.Errorf("gateway: client %q: %w", cc.ID, err)
		}
		if pub.ID != cc.ID {
			g.release()
			return nil, fmt.Errorf("gateway: client %q: %s belongs to %q", cc.ID, cc.PublicFile, pub.ID)
		}
		g.clients[cc.ID] = &caller{id: cc.ID, pub: pub, limiter: newLimiter(cc.RateLimit)}
	}
	for i := range cfg.Routes {
		g.routes = append(g.routes, newRoute(&cfg.Routes[i]))
	}
	// Longest prefix first, so the most specific route wins.
	sort.SliceStable(g.routes, func(a, b int) bool { return len(g.routes[a].prefix) > len(g.routes[b].prefix) })

	go g.sweeper()
	return g, nil
}

// Public returns the gateway's public identity, the one clients must pin.
func (g *Gateway) Public() *keys.Public { return g.public }

// Close stops the sweeper and wipes every session and the gateway's secret keys.
// The HTTP server must have stopped serving Handler before Close is called.
func (g *Gateway) Close() {
	close(g.stop)
	<-g.stopped
	for _, s := range g.sessions.drain() {
		s.close()
	}
	g.release()
}

func (g *Gateway) release() {
	g.rng.Close()
	g.identity.Close()
}

func (g *Gateway) sweeper() {
	defer close(g.stopped)
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-g.stop:
			return
		case <-ticker.C:
			g.sweep()
		}
	}
}

// sweep drops expired sessions, replay entries and idle rate-limit buckets.
func (g *Gateway) sweep() {
	now := g.now()
	for _, s := range g.sessions.expire(now) {
		s.close()
		g.log.Info("session expired", "session", s.id, "client", s.client.id)
	}
	g.replay.sweep(now)
	g.preAuth.sweep(now)
	for _, c := range g.clients {
		c.limiter.sweep(now)
	}
}

// Handler returns the gateway's HTTP surface.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.PathHealth, g.handleHealth)
	mux.HandleFunc("GET "+wire.PathWellKnown, g.handleWellKnown)
	mux.HandleFunc("POST "+wire.PathEnvelope, g.handleEnvelope)
	mux.HandleFunc("POST "+wire.PathSession, g.handleHandshake)
	mux.HandleFunc("POST "+wire.PathSession+"/{id}", g.handleFrame)
	return mux
}

func (g *Gateway) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type wellKnownLimits struct {
	MaxBodyBytes     int64 `json:"max_body_bytes"`
	ClockSkewSeconds int   `json:"clock_skew_seconds"`
}

type wellKnown struct {
	Protocol         string          `json:"protocol"`
	QryptonVersion   string          `json:"qrypton_version"`
	Modes            []string        `json:"modes"`
	ServerTimeMillis int64           `json:"server_time_ms"`
	Limits           wellKnownLimits `json:"limits"`
	Gateway          *keys.Public    `json:"gateway"`
}

// handleWellKnown publishes the gateway's public keys. It is a convenience for
// bootstrapping: a client must compare the fingerprints with a trusted copy before
// pinning them, because this document itself is not authenticated.
func (g *Gateway) handleWellKnown(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, wellKnown{
		Protocol:         wire.Protocol,
		QryptonVersion:   qrypton.Version(),
		Modes:            []string{modeEnvelope, modeSession},
		ServerTimeMillis: g.now().UnixMilli(),
		Limits: wellKnownLimits{
			MaxBodyBytes:     g.cfg.MaxBodyBytes,
			ClockSkewSeconds: g.cfg.ClockSkewSeconds,
		},
		Gateway: g.public,
	})
}

// admit runs the checks every protected endpoint starts with: the media type and the
// per-address rate limit. Neither needs the body or any cryptography.
func (g *Gateway) admit(w http.ResponseWriter, r *http.Request, mode, media string) bool {
	if !hasMedia(r, media) {
		g.reject(w, r, mode, "", http.StatusUnsupportedMediaType, "unsupported_media_type", "media_type")
		return false
	}
	if !g.preAuth.allow(remoteIP(r), g.now()) {
		g.reject(w, r, mode, "", http.StatusTooManyRequests, "rate_limited", "pre_auth_rate_limit")
		return false
	}
	return true
}

// body reads the protected message, up to limit bytes.
func (g *Gateway) body(w http.ResponseWriter, r *http.Request, mode string, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			g.reject(w, r, mode, "", http.StatusRequestEntityTooLarge, "too_large", "wire_limit")
		} else {
			g.reject(w, r, mode, "", http.StatusBadRequest, "bad_request", "read_body")
		}
		return nil, false
	}
	return body, true
}

// timestamp reads the sender's clock and checks that it is close to the gateway's.
// Both values are public, so the precise failure can be reported.
func (g *Gateway) timestamp(w http.ResponseWriter, r *http.Request, mode string) (int64, bool) {
	ms, ok := wire.ParseTimestamp(r.Header.Get(wire.HeaderTimestamp))
	if !ok {
		g.reject(w, r, mode, "", http.StatusBadRequest, "bad_timestamp", "bad_timestamp")
		return 0, false
	}
	skew := g.now().Sub(time.UnixMilli(ms))
	if skew < 0 {
		skew = -skew
	}
	if skew > g.cfg.ClockSkew() {
		g.reject(w, r, mode, "", http.StatusUnauthorized, "stale_timestamp", "stale_timestamp")
		return 0, false
	}
	return ms, true
}

// unauthorized is the single answer to everything that depends on a secret or on the
// gateway's configuration: an unknown client, a failed signature, a replay, an unknown
// session. The reason only goes to the log.
func (g *Gateway) unauthorized(w http.ResponseWriter, r *http.Request, mode, clientID, reason string) {
	g.reject(w, r, mode, clientID, http.StatusUnauthorized, "unauthorized", reason)
}

func (g *Gateway) reject(w http.ResponseWriter, r *http.Request, mode, clientID string, status int, code, reason string) {
	if clientID != "" && !keys.ValidID(clientID) {
		clientID = "<invalid>"
	}
	g.log.Warn("rejected", "mode", mode, "client", clientID, "status", status, "reason", reason, "remote", remoteIP(r))
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeSealed(w http.ResponseWriter, media string, body []byte) {
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func hasMedia(r *http.Request, media string) bool {
	value := r.Header.Get("Content-Type")
	if i := strings.IndexByte(value, ';'); i >= 0 {
		value = value[:i]
	}
	return strings.EqualFold(strings.TrimSpace(value), media)
}

// remoteIP is the peer address of the connection. Forwarding headers are ignored on
// purpose: anyone can set them.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
