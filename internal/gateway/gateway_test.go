package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"

	"github.com/fabrianivan/qrypton-gateway/client"
	"github.com/fabrianivan/qrypton-gateway/internal/config"
	"github.com/fabrianivan/qrypton-gateway/internal/tunnel"
	"github.com/fabrianivan/qrypton-gateway/keys"
	"github.com/fabrianivan/qrypton-gateway/wire"
)

var ctx = context.Background()

func TestPublicEndpoints(t *testing.T) {
	h := newHarness(t, nil)

	res, err := h.client.Get(h.srv.URL + wire.PathHealth)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("health: got %d", res.StatusCode)
	}

	res, err = h.client.Get(h.srv.URL + wire.PathWellKnown)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var doc struct {
		Protocol       string       `json:"protocol"`
		QryptonVersion string       `json:"qrypton_version"`
		Modes          []string     `json:"modes"`
		Gateway        *keys.Public `json:"gateway"`
	}
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		t.Fatalf("well-known: %v", err)
	}
	if doc.Protocol != wire.Protocol || doc.QryptonVersion != qrypton.Version() || len(doc.Modes) != 2 {
		t.Errorf("well-known: unexpected document %+v", doc)
	}
	if doc.Gateway == nil ||
		hex.EncodeToString(doc.Gateway.VerifyingKeyFingerprint) != hex.EncodeToString(h.gwPub.VerifyingKeyFingerprint) ||
		hex.EncodeToString(doc.Gateway.KemPublicKeyFingerprint) != hex.EncodeToString(h.gwPub.KemPublicKeyFingerprint) {
		t.Errorf("well-known: published keys are not the gateway's")
	}

	// The protected endpoints only take POST.
	res, err = h.client.Get(h.srv.URL + wire.PathEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET %s: got %d, want 405", wire.PathEnvelope, res.StatusCode)
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	h := newHarness(t, nil)
	alice := h.as("alice")

	resp, err := alice.Do(ctx, &client.Request{
		Method: "POST",
		Path:   "/api/echo/orders/42?expand=items",
		Header: http.Header{
			"Content-Type": {"application/json"},
			"X-Trace":      {"abc"},
			// A client must not be able to choose the identity the upstream sees.
			"X-Qgw-Client":    {"root"},
			"X-Forwarded-For": {"10.0.0.1"},
		},
		Body: []byte(`{"qty":3}`),
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.Status != http.StatusOK || resp.Source != wire.SourceUpstream {
		t.Fatalf("got %d from %s", resp.Status, resp.Source)
	}
	if resp.Header.Get("X-Echo-Upstream") != "echo" {
		t.Errorf("upstream response headers were not carried back: %v", resp.Header)
	}
	rep := report(t, resp)
	if rep.Method != "POST" || rep.Path != "/orders/42" || rep.Query != "expand=items" || rep.Body != `{"qty":3}` {
		t.Errorf("upstream saw %s %s?%s %q", rep.Method, rep.Path, rep.Query, rep.Body)
	}
	for name, want := range map[string]string{
		"X-Qgw-Client": "alice",
		"X-Qgw-Mode":   "envelope",
		"X-Trace":      "abc",
		"Content-Type": "application/json",
	} {
		if got := rep.Header[name]; len(got) != 1 || got[0] != want {
			t.Errorf("upstream header %s = %v, want %q", name, got, want)
		}
	}
	if _, present := rep.Header["X-Forwarded-For"]; present {
		t.Errorf("a client-supplied X-Forwarded-For reached the upstream")
	}
	if len(rep.Header["X-Qgw-Request-Id"]) != 1 || !wire.ValidRequestID(rep.Header["X-Qgw-Request-Id"][0]) {
		t.Errorf("upstream did not get a request id: %v", rep.Header["X-Qgw-Request-Id"])
	}
}

// TestEnvelopeRejections sends what an attacker could send. Every case that depends
// on a secret or on the gateway's configuration must get the same answer.
func TestEnvelopeRejections(t *testing.T) {
	h := newHarness(t, nil)
	alice, bob, mallory := h.ids["alice"], h.ids["bob"], h.ids["mallory"]
	gwKem := h.gwPub.KemPublicKey
	now := h.nowMillis()
	record := h.record("GET", "/api/echo/x", nil)
	valid := func() []byte { return h.seal(alice, "alice", now, gwKem, record) }

	h.postEnvelope("alice", now, valid()).expect(t, "valid envelope", http.StatusOK, "")

	good := valid()
	cases := []struct {
		name   string
		result rawResult
		status int
		code   string
	}{
		{"client the gateway does not know",
			h.postEnvelope("mallory", now, h.seal(mallory, "mallory", now, gwKem, record)), 401, "unauthorized"},
		{"unregistered key claiming to be alice",
			h.postEnvelope("alice", now, h.seal(mallory, "alice", now, gwKem, record)), 401, "unauthorized"},
		{"registered bob claiming to be alice",
			h.postEnvelope("alice", now, h.seal(bob, "alice", now, gwKem, record)), 401, "unauthorized"},
		{"alice's envelope presented as bob's",
			h.postEnvelope("bob", now, valid()), 401, "unauthorized"},
		{"bit flipped in the KEM ciphertext",
			h.postEnvelope("alice", now, flip(good, 100)), 401, "unauthorized"},
		{"bit flipped in the AEAD ciphertext",
			h.postEnvelope("alice", now, flip(good, 15+1600+60)), 401, "unauthorized"},
		{"bit flipped in the signature",
			h.postEnvelope("alice", now, flip(good, len(good)-5)), 401, "unauthorized"},
		{"truncated envelope",
			h.postEnvelope("alice", now, good[:len(good)-1]), 401, "unauthorized"},
		{"trailing byte appended",
			h.postEnvelope("alice", now, append(valid(), 0)), 401, "unauthorized"},
		{"timestamp header moved by one millisecond",
			h.postEnvelope("alice", now+1, valid()), 401, "unauthorized"},
		{"sealed for another gateway",
			h.postEnvelope("alice", now, h.seal(alice, "alice", now, mallory.Kem.PublicKey(), record)), 401, "unauthorized"},
		{"not an envelope at all",
			h.postEnvelope("alice", now, []byte("GET /api/admin HTTP/1.1")), 401, "unauthorized"},
		{"empty body",
			h.postEnvelope("alice", now, nil), 401, "unauthorized"},
		{"no client header",
			h.postEnvelope("", now, valid()), 401, "unauthorized"},
		{"stale timestamp",
			h.postEnvelope("alice", now-31_000, h.seal(alice, "alice", now-31_000, gwKem, record)), 401, "stale_timestamp"},
		{"timestamp from the future",
			h.postEnvelope("alice", now+90_000, h.seal(alice, "alice", now+90_000, gwKem, record)), 401, "stale_timestamp"},
		{"missing timestamp",
			h.post(wire.PathEnvelope, wire.MediaEnvelope, "alice", "", valid()), 400, "bad_timestamp"},
		{"malformed timestamp",
			h.post(wire.PathEnvelope, wire.MediaEnvelope, "alice", "yesterday", valid()), 400, "bad_timestamp"},
		{"wrong media type",
			h.post(wire.PathEnvelope, "application/json", "alice", wire.FormatTimestamp(now), valid()), 415, "unsupported_media_type"},
	}
	for _, tc := range cases {
		tc.result.expect(t, tc.name, tc.status, tc.code)
	}
}

func TestEnvelopeReplay(t *testing.T) {
	h := newHarness(t, nil)
	now := h.nowMillis()
	envelope := h.seal(h.ids["alice"], "alice", now, h.gwPub.KemPublicKey, h.record("POST", "/api/echo/pay", []byte("100")))

	h.postEnvelope("alice", now, envelope).expect(t, "first delivery", http.StatusOK, "")
	h.postEnvelope("alice", now, envelope).expect(t, "immediate replay", 401, "unauthorized")

	// Racing copies of one envelope: exactly one may be accepted.
	raced := h.seal(h.ids["alice"], "alice", now, h.gwPub.KemPublicKey, h.record("POST", "/api/echo/pay", []byte("100")))
	var wg sync.WaitGroup
	results := make([]rawResult, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = h.postEnvelope("alice", now, raced)
		}()
	}
	wg.Wait()
	accepted := 0
	for _, r := range results {
		if r.status == http.StatusOK {
			accepted++
		}
	}
	if accepted != 1 {
		t.Errorf("racing replays: %d copies accepted, want exactly 1", accepted)
	}

	// Once the skew window has passed the replay cache may forget the envelope,
	// because the timestamp alone now rejects it.
	h.clock.Advance(40 * time.Second)
	h.gw.sweep()
	h.postEnvelope("alice", now, envelope).expect(t, "replay after the window", 401, "stale_timestamp")
}

// swapTransport answers every request after the first with the first response, the
// way an attacker in the path could try to pass off an old answer.
type swapTransport struct {
	base  http.RoundTripper
	saved []byte
	calls int
	edit  func([]byte) []byte
}

func (s *swapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := s.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	s.calls++
	switch {
	case s.edit != nil:
		body = s.edit(body)
	case s.calls == 1:
		s.saved = body
	default:
		body = s.saved
	}
	res.Body = io.NopCloser(strings.NewReader(string(body)))
	res.ContentLength = int64(len(body))
	return res, nil
}

func TestClientRejectsUntrustedResponses(t *testing.T) {
	h := newHarness(t, nil)
	newClient := func(transport http.RoundTripper, gatewayKeys *keys.Public) *client.Client {
		c, err := client.New(client.Config{
			GatewayURL: h.srv.URL,
			Identity:   h.ids["alice"],
			Gateway:    gatewayKeys,
			HTTPClient: &http.Client{Transport: transport},
			Now:        h.clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	req := &client.Request{Method: "GET", Path: "/api/echo/balance"}

	// A genuine response to an earlier request, replayed as the answer to a new one.
	swap := newClient(&swapTransport{base: http.DefaultTransport}, h.gwPub)
	if _, err := swap.Do(ctx, req); err != nil {
		t.Fatalf("first request: %v", err)
	}
	if _, err := swap.Do(ctx, req); !errors.Is(err, client.ErrBadResponse) {
		t.Errorf("replayed response: got %v, want ErrBadResponse", err)
	}

	// A response modified in transit.
	tamper := newClient(&swapTransport{base: http.DefaultTransport, edit: func(b []byte) []byte { return flip(b, len(b)/2) }}, h.gwPub)
	if _, err := tamper.Do(ctx, req); !errors.Is(err, client.ErrBadResponse) {
		t.Errorf("tampered response: got %v, want ErrBadResponse", err)
	}

	// A client that pinned other keys than the gateway's: its request is sealed for
	// a key the gateway does not hold, so the gateway refuses it.
	other, err := h.ids["mallory"].Public()
	if err != nil {
		t.Fatal(err)
	}
	var refusal *client.GatewayError
	if _, err := newClient(http.DefaultTransport, other).Do(ctx, req); !errors.As(err, &refusal) || refusal.Status != 401 {
		t.Errorf("wrong pinned keys: got %v, want a 401 GatewayError", err)
	}
}

func TestRoutingPolicy(t *testing.T) {
	h := newHarness(t, nil)
	alice, bob := h.as("alice"), h.as("bob")
	get := func(c *client.Client, method, path string) (*client.Response, error) {
		return c.Do(ctx, &client.Request{Method: method, Path: path})
	}

	resp, err := get(alice, "GET", "/api/admin/users")
	if err != nil || resp.Status != 200 {
		t.Fatalf("alice on /api/admin: %v %+v", err, resp)
	}
	if rep := report(t, resp); rep.Path != "/api/admin/users" {
		t.Errorf("prefix was stripped on a route that does not strip: %s", rep.Path)
	}

	resp, err = get(bob, "GET", "/api/admin/users")
	expectGateway(t, "bob on alice's route", resp, err, 403, "forbidden")
	resp, err = get(alice, "POST", "/api/admin/users")
	expectGateway(t, "method the route does not allow", resp, err, 405, "method_not_allowed")
	resp, err = get(alice, "GET", "/internal/metrics")
	expectGateway(t, "path without a route", resp, err, 404, "no_route")
	resp, err = get(alice, "GET", "/api/echoes")
	expectGateway(t, "prefix matched on a partial segment", resp, err, 404, "no_route")

	// Paths that could reach /api/admin by another spelling.
	for _, p := range []string{
		"/api/echo/../admin/users",
		"/api/echo/%2e%2e/admin/users",
		"/api/echo/%2E%2E%2Fadmin/users",
		"/api/echo//admin",
		"/api/echo/a%2Fb",
		"/api/echo/a%5Cb",
		"/api/echo/./x",
		"//evil.example/api/echo",
		"/api/echo/%00",
	} {
		resp, err = get(bob, "GET", p)
		expectGateway(t, "path "+p, resp, err, 400, "bad_path")
	}

	resp, err = get(alice, "GET", "/api/echo/status/418")
	if err != nil || resp.Status != 418 || resp.Source != wire.SourceUpstream {
		t.Errorf("upstream status was not passed through: %v %+v", err, resp)
	}
	resp, err = get(alice, "GET", "/api/echo/redirect")
	if err != nil || resp.Status != http.StatusFound || resp.Header.Get("Location") != "/redirected" {
		t.Errorf("the gateway followed a redirect instead of returning it: %v %+v", err, resp)
	}
	resp, err = alice.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/x", Header: http.Header{"X-Bad": {"a\r\nX-Qgw-Client: root"}}})
	expectGateway(t, "header injection", resp, err, 400, "bad_header")
}

func TestLimits(t *testing.T) {
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	h := newHarness(t, func(cfg *config.Config) {
		cfg.MaxBodyBytes = 1024
		cfg.UpstreamTimeoutSeconds = 1
		cfg.Clients[1].RateLimit = &config.RateLimit{RPS: 0.001, Burst: 2}
		cfg.Routes = append(cfg.Routes, config.Route{Prefix: "/api/down", Upstream: down.URL})
	})
	alice, bob := h.as("alice"), h.as("bob")

	resp, err := alice.Do(ctx, &client.Request{Method: "POST", Path: "/api/echo/upload", Body: make([]byte, 2000)})
	expectGateway(t, "body over max_body_bytes", resp, err, 413, "body_too_large")

	var refusal *client.GatewayError
	_, err = alice.Do(ctx, &client.Request{Method: "POST", Path: "/api/echo/upload", Body: make([]byte, 200_000)})
	if !errors.As(err, &refusal) || refusal.Status != 413 {
		t.Errorf("message over the wire limit: got %v, want a 413 GatewayError", err)
	}

	resp, err = alice.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/bytes/5000"})
	expectGateway(t, "upstream answer over max_body_bytes", resp, err, 502, "upstream_response_too_large")
	resp, err = alice.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/slow?ms=5000"})
	expectGateway(t, "slow upstream", resp, err, 504, "upstream_timeout")
	resp, err = alice.Do(ctx, &client.Request{Method: "GET", Path: "/api/down/x"})
	expectGateway(t, "unreachable upstream", resp, err, 502, "upstream_unreachable")

	for n := 1; n <= 3; n++ {
		resp, err = bob.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/x"})
		if n <= 2 {
			if err != nil || resp.Status != 200 {
				t.Errorf("bob request %d inside the burst: %v %+v", n, err, resp)
			}
		} else {
			expectGateway(t, "bob over his rate limit", resp, err, 429, "rate_limited")
		}
	}
}

func TestPreAuthRateLimit(t *testing.T) {
	h := newHarness(t, func(cfg *config.Config) {
		cfg.PreAuthRateLimit = &config.RateLimit{RPS: 0.001, Burst: 3}
	})
	now := h.nowMillis()
	for n := 1; n <= 3; n++ {
		h.postEnvelope("alice", now, []byte("junk")).expect(t, fmt.Sprintf("junk %d inside the burst", n), 401, "unauthorized")
	}
	h.postEnvelope("alice", now, []byte("junk")).expect(t, "junk over the limit", 429, "rate_limited")
}

func TestSessionRoundTrip(t *testing.T) {
	h := newHarness(t, func(cfg *config.Config) { cfg.Session.RatchetEvery = 2 })
	alice := h.as("alice")

	s, err := alice.OpenSession(ctx)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	s.RatchetEvery = 3
	if h.gw.sessions.count() != 1 {
		t.Fatalf("gateway holds %d sessions, want 1", h.gw.sessions.count())
	}

	var lastEpoch uint64
	for n := 1; n <= 7; n++ {
		body := fmt.Sprintf("message %d", n)
		resp, err := s.Do(ctx, &client.Request{Method: "POST", Path: "/api/echo/chat", Body: []byte(body)})
		if err != nil {
			t.Fatalf("request %d: %v", n, err)
		}
		rep := report(t, resp)
		if resp.Status != 200 || rep.Body != body || rep.Path != "/chat" {
			t.Fatalf("request %d: got %d %q on %s", n, resp.Status, rep.Body, rep.Path)
		}
		if got := rep.Header["X-Qgw-Mode"]; len(got) != 1 || got[0] != "session" {
			t.Errorf("request %d: upstream saw mode %v", n, got)
		}
		epoch, err := s.Epoch()
		if err != nil || epoch < lastEpoch {
			t.Fatalf("request %d: epoch went from %d to %d (%v)", n, lastEpoch, epoch, err)
		}
		lastEpoch = epoch
	}
	// The gateway took a KEM ratchet step on responses 2, 4 and 6, the client on
	// requests 3 and 6.
	if lastEpoch != 5 {
		t.Errorf("after 7 exchanges the session is at epoch %d, want 5", lastEpoch)
	}

	// Policy applies inside a session exactly as it does in envelope mode.
	resp, err := s.Do(ctx, &client.Request{Method: "POST", Path: "/api/admin/users"})
	expectGateway(t, "method not allowed inside a session", resp, err, 405, "method_not_allowed")

	if err := s.Close(ctx); err != nil {
		t.Errorf("Close: %v", err)
	}
	if h.gw.sessions.count() != 0 {
		t.Errorf("gateway still holds %d sessions after Close", h.gw.sessions.count())
	}
	if _, err := s.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/x"}); !errors.Is(err, client.ErrSessionBroken) {
		t.Errorf("request on a closed session: got %v, want ErrSessionBroken", err)
	}
}

// rawSession performs the handshake by hand, so that the tests hold the ratchet and
// can produce the exact frames they want to send.
type rawSession struct {
	ratchet *qrypton.Session
	id      string
	rawID   []byte
}

func (h *harness) handshake(signer *keys.Identity, claimedID string, ts int64) (*qrypton.PendingAuthenticatedSession, []byte) {
	h.t.Helper()
	pending, init, err := qrypton.InitiateSessionAuthenticated(
		signer.Sig, h.gwPub.VerifyingKey, h.gwPub.KemPublicKey, wire.SessionContext(claimedID, ts), h.rng)
	if err != nil {
		h.t.Fatalf("InitiateSessionAuthenticated: %v", err)
	}
	h.t.Cleanup(pending.Close)
	return pending, init
}

func (h *harness) openRaw(id string) *rawSession {
	h.t.Helper()
	ts := h.nowMillis()
	pending, init := h.handshake(h.ids[id], id, ts)
	res := h.post(wire.PathSession, wire.MediaHandshake, id, wire.FormatTimestamp(ts), init)
	if res.status != http.StatusOK {
		h.t.Fatalf("handshake: got %d %q", res.status, res.code)
	}
	ratchet, err := pending.Finish(res.body)
	if err != nil {
		h.t.Fatalf("Finish: %v", err)
	}
	h.t.Cleanup(ratchet.Close)
	rawID, err := ratchet.SessionID()
	if err != nil {
		h.t.Fatal(err)
	}
	if res.header.Get(wire.HeaderSession) != hex.EncodeToString(rawID) {
		h.t.Fatalf("gateway announced session %q, derived %x", res.header.Get(wire.HeaderSession), rawID)
	}
	return &rawSession{ratchet: ratchet, id: hex.EncodeToString(rawID), rawID: rawID}
}

func (h *harness) frame(s *rawSession, path string) []byte {
	h.t.Helper()
	frame, err := s.ratchet.Encrypt(h.record("GET", path, nil), wire.SessionRequestAAD(s.rawID))
	if err != nil {
		h.t.Fatalf("Encrypt: %v", err)
	}
	return frame
}

func (h *harness) postFrame(sessionID string, frame []byte) rawResult {
	h.t.Helper()
	return h.post(wire.PathSession+"/"+sessionID, wire.MediaFrame, "", "", frame)
}

// answer decrypts a response frame and returns the status inside it.
func (h *harness) answer(s *rawSession, res rawResult) int {
	h.t.Helper()
	if res.status != http.StatusOK {
		h.t.Fatalf("frame refused: %d %q", res.status, res.code)
	}
	plaintext, err := s.ratchet.Decrypt(res.body, wire.SessionResponseAAD(s.rawID))
	if err != nil {
		h.t.Fatalf("response frame did not decrypt: %v", err)
	}
	var resp wire.Response
	if err := json.Unmarshal(plaintext, &resp); err != nil {
		h.t.Fatal(err)
	}
	return resp.Status
}

func TestSessionRejections(t *testing.T) {
	h := newHarness(t, nil)
	alice := h.openRaw("alice")
	bob := h.openRaw("bob")

	first := h.frame(alice, "/api/echo/1")
	if status := h.answer(alice, h.postFrame(alice.id, first)); status != 200 {
		t.Fatalf("first frame: inner status %d", status)
	}
	h.postFrame(alice.id, first).expect(t, "replayed frame", 401, "unauthorized")

	second := h.frame(alice, "/api/echo/2")
	h.postFrame(alice.id, flip(second, len(second)-1)).expect(t, "tampered frame", 401, "unauthorized")
	h.postFrame(alice.id, second[:len(second)-1]).expect(t, "truncated frame", 401, "unauthorized")
	h.postFrame(alice.id, []byte("junk")).expect(t, "junk frame", 401, "unauthorized")
	h.postFrame(strings.Repeat("0", 64), second).expect(t, "unknown session", 401, "unauthorized")
	h.postFrame(bob.id, second).expect(t, "alice's frame on bob's session", 401, "unauthorized")
	h.post(wire.PathSession+"/"+alice.id, wire.MediaEnvelope, "", "", second).expect(t, "wrong media type", 415, "unsupported_media_type")

	// A frame that arrives ahead of an earlier one is refused, and so is every other
	// forgery above, without disturbing the session: the withheld frame still works.
	third := h.frame(alice, "/api/echo/3")
	h.postFrame(alice.id, third).expect(t, "frame delivered out of order", 401, "unauthorized")
	if status := h.answer(alice, h.postFrame(alice.id, second)); status != 200 {
		t.Errorf("second frame after the forgeries: inner status %d", status)
	}
	if status := h.answer(alice, h.postFrame(alice.id, third)); status != 200 {
		t.Errorf("third frame: inner status %d", status)
	}
	// Bob's session was not disturbed by alice's frame either.
	if status := h.answer(bob, h.postFrame(bob.id, h.frame(bob, "/api/admin/x"))); status != 403 {
		t.Errorf("bob on /api/admin inside a session: inner status %d, want 403", status)
	}
}

func TestHandshakeRejections(t *testing.T) {
	h := newHarness(t, nil)
	now := h.nowMillis()
	stamp := wire.FormatTimestamp(now)
	post := func(clientID, timestamp string, init []byte) rawResult {
		return h.post(wire.PathSession, wire.MediaHandshake, clientID, timestamp, init)
	}

	_, init := h.handshake(h.ids["alice"], "alice", now)
	post("alice", stamp, init).expect(t, "valid handshake", http.StatusOK, "")
	post("alice", stamp, init).expect(t, "replayed handshake", 401, "unauthorized")

	_, fresh := h.handshake(h.ids["alice"], "alice", now)
	post("alice", wire.FormatTimestamp(now+1), fresh).expect(t, "timestamp header moved", 401, "unauthorized")
	post("bob", stamp, fresh).expect(t, "alice's handshake presented as bob's", 401, "unauthorized")
	post("alice", stamp, flip(fresh, 10)).expect(t, "tampered key share", 401, "unauthorized")
	post("alice", stamp, flip(fresh, len(fresh)-5)).expect(t, "tampered signature", 401, "unauthorized")
	post("alice", stamp, fresh[:len(fresh)-1]).expect(t, "short handshake", 400, "bad_handshake")
	post("alice", stamp, append(fresh, 0)).expect(t, "long handshake", 413, "too_large")

	_, forged := h.handshake(h.ids["mallory"], "alice", now)
	post("alice", stamp, forged).expect(t, "unregistered key claiming to be alice", 401, "unauthorized")
	_, unknown := h.handshake(h.ids["mallory"], "mallory", now)
	post("mallory", stamp, unknown).expect(t, "client the gateway does not know", 401, "unauthorized")

	_, stale := h.handshake(h.ids["alice"], "alice", now-31_000)
	post("alice", wire.FormatTimestamp(now-31_000), stale).expect(t, "stale handshake", 401, "stale_timestamp")

	if got := h.gw.sessions.count(); got != 1 {
		t.Errorf("gateway holds %d sessions, want only the valid one", got)
	}
}

func TestSessionLifecycle(t *testing.T) {
	h := newHarness(t, func(cfg *config.Config) {
		cfg.Session.MaxPerClient = 2
		cfg.Session.IdleTimeoutSeconds = 120
	})
	alice := h.as("alice")
	open := func() *client.Session {
		t.Helper()
		s, err := alice.OpenSession(ctx)
		if err != nil {
			t.Fatalf("OpenSession: %v", err)
		}
		return s
	}
	use := func(s *client.Session) error {
		_, err := s.Do(ctx, &client.Request{Method: "GET", Path: "/api/echo/x"})
		return err
	}

	used, unused := open(), open()
	if err := use(used); err != nil {
		t.Fatalf("first request: %v", err)
	}
	var refusal *client.GatewayError
	if _, err := alice.OpenSession(ctx); !errors.As(err, &refusal) || refusal.Status != 503 || refusal.Code != "session_capacity" {
		t.Errorf("third session: got %v, want 503 session_capacity", err)
	}
	// Another client is not affected by alice's sessions.
	if s, err := h.as("bob").OpenSession(ctx); err != nil {
		t.Errorf("bob's session: %v", err)
	} else {
		defer s.Close(ctx)
	}

	// A session that never carried a frame is dropped after 30 seconds.
	h.clock.Advance(31 * time.Second)
	h.gw.sweep()
	if err := use(unused); !errors.As(err, &refusal) || refusal.Status != 401 {
		t.Errorf("unconfirmed session after 31 s: got %v, want a 401 GatewayError", err)
	}
	if err := use(unused); !errors.Is(err, client.ErrSessionBroken) {
		t.Errorf("session after a failed exchange: got %v, want ErrSessionBroken", err)
	}
	if err := use(used); err != nil {
		t.Errorf("confirmed session after 31 s: %v", err)
	}
	// The slot is free again.
	replacement := open()
	defer replacement.Close(ctx)

	// A session that carried frames is dropped once it has been idle for too long.
	h.clock.Advance(121 * time.Second)
	h.gw.sweep()
	if err := use(used); !errors.As(err, &refusal) || refusal.Status != 401 {
		t.Errorf("idle session: got %v, want a 401 GatewayError", err)
	}
	if got := h.gw.sessions.count(); got != 0 {
		t.Errorf("gateway holds %d sessions after everything expired", got)
	}
}

func TestConcurrentClients(t *testing.T) {
	h := newHarness(t, nil)
	alice, bob := h.as("alice"), h.as("bob")
	var wg sync.WaitGroup
	errs := make(chan error, 64)

	for worker := 0; worker < 8; worker++ {
		c, name := alice, "alice"
		if worker%2 == 1 {
			c, name = bob, "bob"
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 4; n++ {
				body := fmt.Sprintf("%s-%d-%d", name, worker, n)
				resp, err := c.Do(ctx, &client.Request{Method: "POST", Path: "/api/echo/c", Body: []byte(body)})
				if err != nil {
					errs <- fmt.Errorf("envelope %s: %w", body, err)
					return
				}
				var rep struct {
					Body   string              `json:"body"`
					Header map[string][]string `json:"header"`
				}
				if json.Unmarshal(resp.Body, &rep) != nil || rep.Body != body || rep.Header["X-Qgw-Client"][0] != name {
					errs <- fmt.Errorf("envelope %s: answer belongs to another request: %s", body, resp.Body)
					return
				}
			}
		}()
	}
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := alice.OpenSession(ctx)
			if err != nil {
				errs <- fmt.Errorf("session %d: %w", worker, err)
				return
			}
			defer s.Close(ctx)
			s.RatchetEvery = 2
			for n := 0; n < 6; n++ {
				body := fmt.Sprintf("session-%d-%d", worker, n)
				resp, err := s.Do(ctx, &client.Request{Method: "POST", Path: "/api/echo/s", Body: []byte(body)})
				if err != nil {
					errs <- fmt.Errorf("session %s: %w", body, err)
					return
				}
				var rep struct {
					Body string `json:"body"`
				}
				if json.Unmarshal(resp.Body, &rep) != nil || rep.Body != body {
					errs <- fmt.Errorf("session %s: answer belongs to another request: %s", body, resp.Body)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestTunnel(t *testing.T) {
	h := newHarness(t, func(cfg *config.Config) { cfg.Session.RatchetEvery = 2 })
	serve := func(id, mode string) *httptest.Server {
		tun, err := tunnel.New(h.as(id), tunnel.Config{Mode: mode, MaxBody: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(tun)
		t.Cleanup(func() {
			srv.Close()
			tun.Close(ctx)
		})
		return srv
	}
	type result struct {
		status int
		header http.Header
		rep    struct {
			Path   string              `json:"path"`
			Query  string              `json:"query"`
			Body   string              `json:"body"`
			Header map[string][]string `json:"header"`
		}
	}
	do := func(method, url, body string) result {
		t.Helper()
		req, err := http.NewRequest(method, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		defer res.Body.Close()
		out := result{status: res.StatusCode, header: res.Header}
		payload, _ := io.ReadAll(res.Body)
		_ = json.Unmarshal(payload, &out.rep)
		return out
	}

	envelope := serve("alice", tunnel.ModeEnvelope)
	r := do("POST", envelope.URL+"/api/echo/items?page=2", "plain text in")
	if r.status != 200 || r.rep.Path != "/items" || r.rep.Query != "page=2" || r.rep.Body != "plain text in" {
		t.Errorf("envelope tunnel: got %d %+v", r.status, r.rep)
	}
	if r.header.Get("X-Qgw-Tunnel-Mode") != "envelope" || r.header.Get("X-Qgw-Source") != "upstream" || r.rep.Header["X-Qgw-Client"][0] != "alice" {
		t.Errorf("envelope tunnel: headers %v, upstream saw client %v", r.header, r.rep.Header["X-Qgw-Client"])
	}

	bob := serve("bob", tunnel.ModeEnvelope)
	r = do("GET", bob.URL+"/api/admin/users", "")
	if r.status != 403 || r.header.Get("X-Qgw-Source") != "gateway" || r.header.Get("X-Qgw-Error") != "forbidden" {
		t.Errorf("bob through the tunnel on /api/admin: got %d, headers %v", r.status, r.header)
	}

	// A web page in a browser on the same machine must not be able to use the tunnel:
	// neither by posting to it from another origin, nor by pointing its own domain at
	// 127.0.0.1.
	forbidden := func(what string, edit func(*http.Request)) {
		t.Helper()
		req, _ := http.NewRequest("POST", envelope.URL+"/api/echo/transfer", strings.NewReader("amount=100"))
		edit(req)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden || res.Header.Get("X-Qgw-Error") != "cross_site_request" {
			t.Errorf("%s: got %d %q, want 403 cross_site_request", what, res.StatusCode, res.Header.Get("X-Qgw-Error"))
		}
	}
	forbidden("cross-origin form post", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
	forbidden("cross-site fetch", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
	forbidden("DNS rebinding", func(r *http.Request) { r.Host = "evil.example:9090" })

	session := serve("alice", tunnel.ModeSession)
	for n := 1; n <= 4; n++ {
		r = do("GET", session.URL+"/api/echo/n", "")
		if r.status != 200 || r.header.Get("X-Qgw-Tunnel-Mode") != "session" {
			t.Fatalf("session tunnel request %d: got %d, headers %v", n, r.status, r.header)
		}
	}
	if got := r.header.Get("X-Qgw-Session-Epoch"); got != "2" {
		t.Errorf("session tunnel: epoch %q after 4 requests, want 2", got)
	}

	// The gateway loses the session (a restart, an expiry). The request that finds out
	// fails; the tunnel then opens a new session by itself.
	for _, s := range h.gw.sessions.drain() {
		s.close()
	}
	if r = do("GET", session.URL+"/api/echo/n", ""); r.status != http.StatusBadGateway || r.header.Get("X-Qgw-Source") != "tunnel" {
		t.Errorf("request on a lost session: got %d from %q, want 502 from the tunnel", r.status, r.header.Get("X-Qgw-Source"))
	}
	if r = do("GET", session.URL+"/api/echo/n", ""); r.status != 200 {
		t.Errorf("request after the tunnel reopened its session: got %d", r.status)
	}
}

// TestWireOverheads pins the message sizes the README quotes.
func TestWireOverheads(t *testing.T) {
	h := newHarness(t, nil)
	record := h.record("GET", "/api/echo/x", nil)

	envelope := h.seal(h.ids["alice"], "alice", h.nowMillis(), h.gwPub.KemPublicKey, record)
	if wire.EnvelopeOverhead != 6378 {
		t.Errorf("wire.EnvelopeOverhead is %d, want 6378", wire.EnvelopeOverhead)
	}
	if got := len(envelope) - len(record); got != wire.EnvelopeOverhead {
		t.Errorf("envelope overhead is %d bytes, want %d", got, wire.EnvelopeOverhead)
	}
	if qrypton.AuthHandshakeInitLen != 7891 || qrypton.AuthHandshakeResponseLen != 7891 {
		t.Errorf("handshake messages are %d and %d bytes, want 7891", qrypton.AuthHandshakeInitLen, qrypton.AuthHandshakeResponseLen)
	}

	s := h.openRaw("alice")
	aad := wire.SessionRequestAAD(s.rawID)
	frame, err := s.ratchet.Encrypt(record, aad)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(frame) - len(record); got != 104 {
		t.Errorf("frame overhead is %d bytes, want 104", got)
	}
	step, err := s.ratchet.RatchetSend(record, aad, h.rng)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(step) - len(record); got != 3304 {
		t.Errorf("KEM ratchet frame overhead is %d bytes, want 3304", got)
	}
}
