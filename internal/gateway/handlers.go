package gateway

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"

	"github.com/fabrianivan/qrypton-gateway/wire"
)

// handleEnvelope serves envelope mode: one signcrypted request in, one signcrypted
// response out.
//
// The cheap, public checks run first (media type, rate limit, timestamp, replay
// cache), then qrypton verifies the client's hybrid signature and only then decrypts.
// Nothing an unauthenticated caller sends is parsed before that point.
func (g *Gateway) handleEnvelope(w http.ResponseWriter, r *http.Request) {
	started := g.now()
	clientID := r.Header.Get(wire.HeaderClient)
	if !g.admit(w, r, modeEnvelope, wire.MediaEnvelope) {
		return
	}
	ts, ok := g.timestamp(w, r, modeEnvelope)
	if !ok {
		return
	}
	envelope, ok := g.body(w, r, modeEnvelope, g.wireLimit)
	if !ok {
		return
	}
	c := g.clients[clientID]
	if c == nil {
		g.unauthorized(w, r, modeEnvelope, clientID, "unknown_client")
		return
	}
	digest := wire.Digest(envelope)
	replayID := newReplayKey(digest)
	if g.replay.seen(replayID, started) {
		g.unauthorized(w, r, modeEnvelope, clientID, "replay")
		return
	}

	plaintext, err := qrypton.OpenAuthenticated(c.pub.VerifyingKey, g.identity.Kem, envelope, wire.EnvelopeRequestAAD(clientID, ts))
	if err != nil {
		g.unauthorized(w, r, modeEnvelope, clientID, "authentication_failed")
		return
	}
	defer qrypton.SecureZero(plaintext)

	// The envelope stays acceptable until its timestamp leaves the skew window, so it
	// has to be remembered for exactly that long.
	expiry := time.UnixMilli(ts).Add(g.cfg.ClockSkew() + time.Second)
	switch g.replay.add(replayID, expiry, started) {
	case replayDuplicate:
		g.unauthorized(w, r, modeEnvelope, clientID, "replay")
		return
	case replayFull:
		g.reject(w, r, modeEnvelope, clientID, http.StatusServiceUnavailable, "overloaded", "replay_cache_full")
		return
	}

	resp, in, _ := g.process(r.Context(), c, modeEnvelope, plaintext)
	record, err := json.Marshal(resp)
	if err != nil {
		g.reject(w, r, modeEnvelope, clientID, http.StatusInternalServerError, "internal", "marshal_response")
		return
	}
	defer qrypton.SecureZero(record)

	var sealed []byte
	err = g.rng.Do(func(rng *qrypton.Rng) error {
		var err error
		sealed, err = qrypton.SealAuthenticated(g.identity.Sig, c.pub.KemPublicKey, record, wire.EnvelopeResponseAAD(clientID, digest), rng)
		return err
	})
	if err != nil {
		g.reject(w, r, modeEnvelope, clientID, http.StatusInternalServerError, "internal", "seal_response")
		return
	}
	writeSealed(w, wire.MediaEnvelope, sealed)
	g.access(modeEnvelope, c.id, "", in, resp, started)
}

// handleHandshake opens a session. The client's handshake message is signed with its
// hybrid signing key over a context that includes the client identity and timestamp,
// so the gateway verifies the signature before it decapsulates anything, and a
// captured handshake cannot be replayed once its timestamp is stale.
func (g *Gateway) handleHandshake(w http.ResponseWriter, r *http.Request) {
	started := g.now()
	clientID := r.Header.Get(wire.HeaderClient)
	if !g.admit(w, r, modeSession, wire.MediaHandshake) {
		return
	}
	ts, ok := g.timestamp(w, r, modeSession)
	if !ok {
		return
	}
	init, ok := g.body(w, r, modeSession, int64(qrypton.AuthHandshakeInitLen))
	if !ok {
		return
	}
	if len(init) != qrypton.AuthHandshakeInitLen {
		g.reject(w, r, modeSession, clientID, http.StatusBadRequest, "bad_handshake", "handshake_length")
		return
	}
	c := g.clients[clientID]
	if c == nil {
		g.unauthorized(w, r, modeSession, clientID, "unknown_client")
		return
	}
	replayID := newReplayKey(wire.Digest(init))
	if g.replay.seen(replayID, started) {
		g.unauthorized(w, r, modeSession, clientID, "replay")
		return
	}

	var (
		ratchet  *qrypton.Session
		response []byte
	)
	err := g.rng.Do(func(rng *qrypton.Rng) error {
		var err error
		ratchet, response, err = qrypton.RespondSessionAuthenticated(
			g.identity.Sig, g.identity.Kem, c.pub.VerifyingKey, init, wire.SessionContext(clientID, ts), rng)
		return err
	})
	if err != nil {
		g.unauthorized(w, r, modeSession, clientID, "authentication_failed")
		return
	}

	expiry := time.UnixMilli(ts).Add(g.cfg.ClockSkew() + time.Second)
	switch g.replay.add(replayID, expiry, started) {
	case replayDuplicate:
		ratchet.Close()
		g.unauthorized(w, r, modeSession, clientID, "replay")
		return
	case replayFull:
		ratchet.Close()
		g.reject(w, r, modeSession, clientID, http.StatusServiceUnavailable, "overloaded", "replay_cache_full")
		return
	}
	if !c.limiter.allow(c.id, started) {
		ratchet.Close()
		g.reject(w, r, modeSession, clientID, http.StatusTooManyRequests, "rate_limited", "client_rate_limit")
		return
	}
	rawID, err := ratchet.SessionID()
	if err != nil {
		ratchet.Close()
		g.reject(w, r, modeSession, clientID, http.StatusInternalServerError, "internal", "session_id")
		return
	}

	s := &session{id: hex.EncodeToString(rawID), rawID: rawID, client: c, ratchet: ratchet}
	expired, err := g.sessions.add(s, started)
	for _, old := range expired {
		old.close()
	}
	if err != nil {
		ratchet.Close()
		g.reject(w, r, modeSession, clientID, http.StatusServiceUnavailable, "session_capacity", "session_capacity")
		return
	}

	w.Header().Set(wire.HeaderSession, s.id)
	writeSealed(w, wire.MediaHandshake, response)
	g.log.Info("session opened", "session", s.id, "client", c.id,
		"dur_ms", float64(g.now().Sub(started).Microseconds())/1000)
}

// handleFrame serves session mode: one ratchet frame in, one ratchet frame out.
//
// The ratchet rejects forged, replayed and out-of-order frames and leaves the session
// untouched when it does, so a rejected frame costs the session nothing.
func (g *Gateway) handleFrame(w http.ResponseWriter, r *http.Request) {
	started := g.now()
	if !g.admit(w, r, modeSession, wire.MediaFrame) {
		return
	}
	frame, ok := g.body(w, r, modeSession, g.wireLimit)
	if !ok {
		return
	}
	s := g.sessions.get(r.PathValue("id"))
	if s == nil {
		g.unauthorized(w, r, modeSession, "", "unknown_session")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		g.unauthorized(w, r, modeSession, s.client.id, "unknown_session")
		return
	}
	plaintext, err := s.ratchet.Decrypt(frame, wire.SessionRequestAAD(s.rawID))
	if err != nil {
		g.unauthorized(w, r, modeSession, s.client.id, "authentication_failed")
		return
	}
	defer qrypton.SecureZero(plaintext)
	g.sessions.touch(s, started)

	resp, in, closeSession := g.process(r.Context(), s.client, modeSession, plaintext)
	if r.Context().Err() != nil {
		// The client is gone. Not answering keeps the gateway's sending chain where
		// the client expects it, so the session survives the abandoned request.
		return
	}
	record, err := json.Marshal(resp)
	if err != nil {
		g.reject(w, r, modeSession, s.client.id, http.StatusInternalServerError, "internal", "marshal_response")
		return
	}
	defer qrypton.SecureZero(record)

	out, err := g.encryptFrame(s, record)
	if err != nil {
		// The sending chain is in an unknown state: the session cannot continue.
		g.sessions.remove(s)
		s.closed = true
		s.ratchet.Close()
		g.reject(w, r, modeSession, s.client.id, http.StatusInternalServerError, "internal", "encrypt_frame")
		return
	}
	writeSealed(w, wire.MediaFrame, out)
	if closeSession {
		g.sessions.remove(s)
		s.closed = true
		s.ratchet.Close()
		g.log.Info("session closed", "session", s.id, "client", s.client.id)
		return
	}
	g.access(modeSession, s.client.id, s.id, in, resp, started)
}

// encryptFrame protects one response. Every RatchetEvery-th response carries a KEM
// ratchet step: fresh X25519 + ML-KEM-1024 key material enters the session, which
// locks out anyone who had stolen its keys.
func (g *Gateway) encryptFrame(s *session, record []byte) ([]byte, error) {
	aad := wire.SessionResponseAAD(s.rawID)
	s.responses++
	if every := g.cfg.Session.RatchetEvery; every > 0 && s.responses%every == 0 {
		var out []byte
		err := g.rng.Do(func(rng *qrypton.Rng) error {
			var err error
			out, err = s.ratchet.RatchetSend(record, aad, rng)
			return err
		})
		if err == nil {
			return out, nil
		}
		// Too many of our steps are still unacknowledged. The step is optional, so
		// fall back to an ordinary frame; qrypton left the session unchanged.
		if !errors.Is(err, qrypton.ErrLimitExceeded) {
			return nil, err
		}
	}
	return s.ratchet.Encrypt(record, aad)
}

// access logs one authenticated exchange. Only the path is logged: a query string or
// a body may carry secrets.
func (g *Gateway) access(mode, clientID, sessionID string, in *wire.Request, resp *wire.Response, started time.Time) {
	p := in.Path
	if u, err := url.ParseRequestURI(in.Path); err == nil {
		p = u.Path
	}
	attrs := []any{
		"mode", mode,
		"client", clientID,
		"method", in.Method,
		"path", p,
		"status", resp.Status,
		"source", resp.Source,
		"dur_ms", float64(g.now().Sub(started).Microseconds()) / 1000,
	}
	if sessionID != "" {
		attrs = append(attrs, "session", sessionID)
	}
	if resp.Error != "" {
		attrs = append(attrs, "error", resp.Error)
	}
	g.log.Info("request", attrs...)
}
