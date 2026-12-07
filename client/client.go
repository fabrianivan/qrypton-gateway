// Package client talks to a qrypton gateway. It seals HTTP requests for the gateway,
// verifies and opens the answers, and never accepts a response it cannot tie to the
// gateway's pinned keys and to the exact request it sent.
package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"

	"github.com/fabrianivan/qrypton-gateway/keys"
	"github.com/fabrianivan/qrypton-gateway/wire"
)

var (
	// ErrBadResponse means the gateway's answer did not authenticate, or did not
	// belong to the request. Nothing in such an answer can be trusted.
	ErrBadResponse = errors.New("qgw: the gateway response failed authentication")
	// ErrSessionBroken means the session can no longer be used and a new one has to
	// be opened. A session breaks when an exchange fails after its request frame was
	// produced, because the two ratchets may no longer agree.
	ErrSessionBroken = errors.New("qgw: the session is broken; open a new one")
)

// GatewayError is a refusal the gateway sent outside the protected channel, before
// the request was authenticated. Its content is not authenticated either.
type GatewayError struct {
	Status int
	Code   string
}

func (e *GatewayError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("qgw: the gateway answered %d", e.Status)
	}
	return fmt.Sprintf("qgw: the gateway answered %d (%s)", e.Status, e.Code)
}

// maxResponseBytes bounds what the client reads from the gateway.
const maxResponseBytes = 64 << 20

// Config describes how to reach a gateway.
type Config struct {
	// GatewayURL is the base URL of the gateway, for example "http://127.0.0.1:8443".
	GatewayURL string
	// Identity holds the caller's secret keys. The client does not close it.
	Identity *keys.Identity
	// Gateway holds the gateway's pinned public keys.
	Gateway *keys.Public
	// HTTPClient carries the ciphertext. Defaults to a client with a 60 s timeout.
	HTTPClient *http.Client
	// Now is the clock. Defaults to time.Now.
	Now func() time.Time
}

// Client sends requests through a gateway. It is safe for concurrent use.
type Client struct {
	base     string
	identity *keys.Identity
	gateway  *keys.Public
	http     *http.Client
	now      func() time.Time
	rng      *keys.RngPool
}

// Request is the HTTP request to deliver to an upstream behind the gateway.
type Request struct {
	Method string
	// Path is the absolute path on the gateway, optionally with a query string.
	Path   string
	Header http.Header
	Body   []byte
}

// Response is the authenticated answer. Source is "upstream" when an upstream
// produced it and "gateway" when the gateway did (a routing or policy error); in the
// latter case Error holds a stable code.
type Response struct {
	Status int
	Source string
	Error  string
	Header http.Header
	Body   []byte
}

// New creates a client. Call Close when done.
func New(cfg Config) (*Client, error) {
	if cfg.Identity == nil || cfg.Gateway == nil {
		return nil, errors.New("qgw: Identity and Gateway are required")
	}
	base := strings.TrimRight(cfg.GatewayURL, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return nil, fmt.Errorf("qgw: gateway URL %q must start with http:// or https://", cfg.GatewayURL)
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	rng, err := keys.NewRngPool(0)
	if err != nil {
		return nil, err
	}
	return &Client{
		base:     base,
		identity: cfg.Identity,
		gateway:  cfg.Gateway,
		http:     cfg.HTTPClient,
		now:      cfg.Now,
		rng:      rng,
	}, nil
}

// Close releases the client's RNG handles.
func (c *Client) Close() { c.rng.Close() }

// Do sends one request in envelope mode: a signcrypted envelope each way.
func (c *Client) Do(ctx context.Context, req *Request) (*Response, error) {
	record, id, err := encodeRequest(req, wire.OpProxy)
	if err != nil {
		return nil, err
	}
	defer qrypton.SecureZero(record)

	ts := c.now().UnixMilli()
	var envelope []byte
	err = c.rng.Do(func(rng *qrypton.Rng) error {
		var err error
		envelope, err = qrypton.SealAuthenticated(c.identity.Sig, c.gateway.KemPublicKey, record, wire.EnvelopeRequestAAD(c.identity.ID, ts), rng)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("qgw: seal request: %w", err)
	}

	sealed, _, err := c.post(ctx, wire.PathEnvelope, wire.MediaEnvelope, ts, envelope)
	if err != nil {
		return nil, err
	}
	plaintext, err := qrypton.OpenAuthenticated(c.gateway.VerifyingKey, c.identity.Kem, sealed, wire.EnvelopeResponseAAD(c.identity.ID, wire.Digest(envelope)))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadResponse, err)
	}
	defer qrypton.SecureZero(plaintext)
	return decodeResponse(plaintext, id)
}

// post sends one protected message and returns the protected answer. Anything but a
// 200 with the expected media type is reported as a GatewayError.
func (c *Client) post(ctx context.Context, path, media string, ts int64, body []byte) ([]byte, http.Header, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	httpReq.Header.Set("Content-Type", media)
	httpReq.Header.Set(wire.HeaderClient, c.identity.ID)
	if ts != 0 {
		httpReq.Header.Set(wire.HeaderTimestamp, wire.FormatTimestamp(ts))
	}
	res, err := c.http.Do(httpReq)
	if err != nil {
		return nil, nil, fmt.Errorf("qgw: reach gateway: %w", err)
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("qgw: read gateway response: %w", err)
	}
	if len(payload) > maxResponseBytes {
		return nil, nil, fmt.Errorf("%w: response too large", ErrBadResponse)
	}
	if res.StatusCode != http.StatusOK {
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(payload, &refusal)
		return nil, nil, &GatewayError{Status: res.StatusCode, Code: refusal.Error}
	}
	if got := res.Header.Get("Content-Type"); got != media {
		return nil, nil, fmt.Errorf("%w: unexpected content type %q", ErrBadResponse, got)
	}
	return payload, res.Header, nil
}

func encodeRequest(req *Request, op string) (record []byte, id string, err error) {
	id, err = wire.NewRequestID()
	if err != nil {
		return nil, "", fmt.Errorf("qgw: request id: %w", err)
	}
	in := wire.Request{V: wire.Version, ID: id, Op: op}
	if op == wire.OpProxy {
		in.Method = strings.ToUpper(req.Method)
		if in.Method == "" {
			in.Method = http.MethodGet
		}
		in.Path = req.Path
		in.Header = req.Header
		in.Body = req.Body
	}
	if err := in.Validate(); err != nil {
		return nil, "", fmt.Errorf("qgw: %w", err)
	}
	record, err = json.Marshal(in)
	return record, id, err
}

func decodeResponse(plaintext []byte, id string) (*Response, error) {
	var out wire.Response
	if err := json.Unmarshal(plaintext, &out); err != nil {
		return nil, fmt.Errorf("%w: malformed response record", ErrBadResponse)
	}
	if out.V != wire.Version || out.ID != id {
		return nil, fmt.Errorf("%w: the response does not answer this request", ErrBadResponse)
	}
	return &Response{
		Status: out.Status,
		Source: out.Source,
		Error:  out.Error,
		Header: http.Header(out.Header),
		Body:   out.Body,
	}, nil
}

// Session is a PQ Double Ratchet session with the gateway. Requests are sent one at
// a time, in order; Do may be called from several goroutines and serialises them.
type Session struct {
	// RatchetEvery makes the client take a KEM ratchet step on every Nth request.
	// Zero leaves KEM ratchet steps to the gateway.
	RatchetEvery int

	c       *Client
	mu      sync.Mutex
	ratchet *qrypton.Session
	id      string
	rawID   []byte
	sent    int
	broken  bool
}

// OpenSession performs the mutually authenticated handshake. Both sides sign their
// handshake message with their hybrid signing key; the gateway's is checked against
// the pinned key before any session key is derived.
func (c *Client) OpenSession(ctx context.Context) (*Session, error) {
	ts := c.now().UnixMilli()
	var (
		pending *qrypton.PendingAuthenticatedSession
		init    []byte
	)
	err := c.rng.Do(func(rng *qrypton.Rng) error {
		var err error
		pending, init, err = qrypton.InitiateSessionAuthenticated(
			c.identity.Sig, c.gateway.VerifyingKey, c.gateway.KemPublicKey, wire.SessionContext(c.identity.ID, ts), rng)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("qgw: start handshake: %w", err)
	}
	defer pending.Close()

	response, header, err := c.post(ctx, wire.PathSession, wire.MediaHandshake, ts, init)
	if err != nil {
		return nil, err
	}
	ratchet, err := pending.Finish(response)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadResponse, err)
	}
	rawID, err := ratchet.SessionID()
	if err != nil {
		ratchet.Close()
		return nil, fmt.Errorf("qgw: session id: %w", err)
	}
	id := hex.EncodeToString(rawID)
	// The identifier is derived from the handshake transcript on both sides, so the
	// one the gateway announces has to be the one computed here.
	if header.Get(wire.HeaderSession) != id {
		ratchet.Close()
		return nil, fmt.Errorf("%w: session identifier mismatch", ErrBadResponse)
	}
	return &Session{c: c, ratchet: ratchet, id: id, rawID: rawID}, nil
}

// ID returns the session identifier in hex.
func (s *Session) ID() string { return s.id }

// Epoch returns the number of KEM ratchet steps the session has gone through.
func (s *Session) Epoch() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ratchet == nil {
		return 0, ErrSessionBroken
	}
	return s.ratchet.Epoch()
}

// Do sends one request through the session.
func (s *Session) Do(ctx context.Context, req *Request) (*Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exchange(ctx, req, wire.OpProxy)
}

// Close tells the gateway to drop the session and wipes the local keys. The session
// is unusable afterwards, whether or not the gateway could be told.
func (s *Session) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ratchet == nil {
		return nil
	}
	var err error
	if !s.broken {
		_, err = s.exchange(ctx, nil, wire.OpClose)
	}
	s.ratchet.Close()
	s.ratchet = nil
	s.broken = true
	return err
}

func (s *Session) exchange(ctx context.Context, req *Request, op string) (*Response, error) {
	if s.broken || s.ratchet == nil {
		return nil, ErrSessionBroken
	}
	record, id, err := encodeRequest(req, op)
	if err != nil {
		return nil, err
	}
	defer qrypton.SecureZero(record)

	aad := wire.SessionRequestAAD(s.rawID)
	s.sent++
	var frame []byte
	if s.RatchetEvery > 0 && s.sent%s.RatchetEvery == 0 {
		err = s.c.rng.Do(func(rng *qrypton.Rng) error {
			var err error
			frame, err = s.ratchet.RatchetSend(record, aad, rng)
			return err
		})
		if errors.Is(err, qrypton.ErrLimitExceeded) {
			frame, err = s.ratchet.Encrypt(record, aad)
		}
	} else {
		frame, err = s.ratchet.Encrypt(record, aad)
	}
	if err != nil {
		s.broken = true
		return nil, fmt.Errorf("qgw: encrypt frame: %w", err)
	}

	// From here on the sending chain has advanced. If the exchange does not complete,
	// the client cannot know whether the gateway consumed the frame.
	sealed, _, err := s.c.post(ctx, wire.PathSession+"/"+s.id, wire.MediaFrame, 0, frame)
	if err != nil {
		s.broken = true
		return nil, err
	}
	plaintext, err := s.ratchet.Decrypt(sealed, wire.SessionResponseAAD(s.rawID))
	if err != nil {
		s.broken = true
		return nil, fmt.Errorf("%w: %v", ErrBadResponse, err)
	}
	defer qrypton.SecureZero(plaintext)
	resp, err := decodeResponse(plaintext, id)
	if err != nil {
		s.broken = true
		return nil, err
	}
	return resp, nil
}
