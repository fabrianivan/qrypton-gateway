// Package wire defines what travels between a client and the gateway: the HTTP
// surface (paths, headers, media types), the request and response records carried
// inside qrypton envelopes and session frames, and the associated data that binds
// every ciphertext to its purpose.
package wire

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	// Protocol names this revision of the gateway protocol.
	Protocol = "qgw/1"

	PathHealth    = "/healthz"
	PathWellKnown = "/.well-known/qrypton-gateway"
	PathEnvelope  = "/v1/envelope"
	PathSession   = "/v1/session"

	// MediaEnvelope is a qrypton signcrypted envelope (suite 0x0002).
	MediaEnvelope = "application/vnd.qgw.envelope"
	// MediaHandshake is a mutually authenticated PQ Double Ratchet handshake message.
	MediaHandshake = "application/vnd.qgw.handshake"
	// MediaFrame is a PQ Double Ratchet session frame (suite 0x0004).
	MediaFrame = "application/vnd.qgw.frame"

	// HeaderClient names the client identity a request claims to come from.
	HeaderClient = "X-Qgw-Client"
	// HeaderTimestamp is the sender's clock in Unix milliseconds. It is bound into the
	// ciphertext, so the gateway can reject stale traffic before doing any cryptography.
	HeaderTimestamp = "X-Qgw-Timestamp"
	// HeaderSession carries the session identifier in a handshake response.
	HeaderSession = "X-Qgw-Session"

	// EnvelopeOverhead is the fixed size a signcrypted envelope adds to its plaintext:
	// header (15) + KEM ciphertext (1600) + AEAD framing (72) + hybrid signature (4691).
	EnvelopeOverhead = 15 + 1600 + 72 + 4691

	// Version is the value of the "v" field of Request and Response.
	Version = 1

	// OpProxy forwards the request to an upstream. OpClose ends a session.
	OpProxy = ""
	OpClose = "close"

	// SourceGateway and SourceUpstream say who produced a Response.
	SourceGateway  = "gateway"
	SourceUpstream = "upstream"
)

// Request is the plaintext a client seals for the gateway: one HTTP request.
type Request struct {
	V      int                 `json:"v"`
	ID     string              `json:"id"`
	Op     string              `json:"op,omitempty"`
	Method string              `json:"method,omitempty"`
	Path   string              `json:"path,omitempty"` // absolute path, optionally with a query
	Header map[string][]string `json:"header,omitempty"`
	Body   []byte              `json:"body,omitempty"`
}

// Response is the plaintext the gateway seals for the client. Source tells whether
// the status comes from the upstream or from the gateway itself; Error is a stable
// code that is only set for gateway-generated responses.
type Response struct {
	V      int                 `json:"v"`
	ID     string              `json:"id"`
	Status int                 `json:"status"`
	Source string              `json:"source"`
	Error  string              `json:"error,omitempty"`
	Header map[string][]string `json:"header,omitempty"`
	Body   []byte              `json:"body,omitempty"`
}

var (
	requestIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	methods          = map[string]bool{
		"GET": true, "HEAD": true, "POST": true, "PUT": true,
		"PATCH": true, "DELETE": true, "OPTIONS": true,
	}
)

// MaxPathLen bounds Request.Path.
const MaxPathLen = 8192

// NewRequestID returns a random 128-bit request identifier.
func NewRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// ValidRequestID reports whether id has the form NewRequestID produces.
func ValidRequestID(id string) bool { return requestIDPattern.MatchString(id) }

// Validate checks the fields the gateway relies on before it routes a request.
func (r *Request) Validate() error {
	if r.V != Version {
		return fmt.Errorf("unsupported request version %d", r.V)
	}
	if !ValidRequestID(r.ID) {
		return errors.New("request id must be 32 lowercase hex characters")
	}
	switch r.Op {
	case OpClose:
		return nil
	case OpProxy:
	default:
		return fmt.Errorf("unknown op %q", r.Op)
	}
	if !methods[r.Method] {
		return fmt.Errorf("unsupported method %q", r.Method)
	}
	if !strings.HasPrefix(r.Path, "/") || len(r.Path) > MaxPathLen {
		return errors.New("path must be absolute and at most 8192 bytes")
	}
	return nil
}

// ParseTimestamp parses the value of HeaderTimestamp.
func ParseTimestamp(s string) (int64, bool) {
	if s == "" || len(s) > 16 {
		return 0, false
	}
	ms, err := strconv.ParseInt(s, 10, 64)
	if err != nil || ms <= 0 {
		return 0, false
	}
	return ms, true
}

// FormatTimestamp formats a Unix-millisecond clock value for HeaderTimestamp.
func FormatTimestamp(ms int64) string { return strconv.FormatInt(ms, 10) }

// Digest is the SHA-512 of a message as sent. The gateway uses it to recognise
// replays, and both sides use it to bind a response to the exact request bytes.
func Digest(message []byte) [sha512.Size]byte { return sha512.Sum512(message) }

// lp appends a length-prefixed field so that adjacent fields cannot be confused.
func lp(dst, field []byte) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(field)))
	return append(dst, field...)
}

// EnvelopeRequestAAD binds a request envelope to its direction, the client identity
// it claims, and the timestamp sent next to it.
func EnvelopeRequestAAD(clientID string, timestampMillis int64) []byte {
	out := lp(nil, []byte(Protocol+"/envelope/request"))
	out = lp(out, []byte(clientID))
	return binary.BigEndian.AppendUint64(out, uint64(timestampMillis))
}

// EnvelopeResponseAAD binds a response envelope to its direction, the client, and the
// digest of the request envelope it answers. A response cannot be replayed or swapped
// onto another request.
func EnvelopeResponseAAD(clientID string, requestDigest [sha512.Size]byte) []byte {
	out := lp(nil, []byte(Protocol+"/envelope/response"))
	out = lp(out, []byte(clientID))
	return append(out, requestDigest[:]...)
}

// SessionContext is the handshake context: it binds a session handshake to the client
// identity and the timestamp sent next to it. It stays far below qrypton's 255-byte
// context limit because client identifiers are at most 64 bytes.
func SessionContext(clientID string, timestampMillis int64) []byte {
	out := lp(nil, []byte(Protocol+"/session/handshake"))
	out = lp(out, []byte(clientID))
	return binary.BigEndian.AppendUint64(out, uint64(timestampMillis))
}

// SessionRequestAAD binds a client-to-gateway frame to its session and direction.
func SessionRequestAAD(sessionID []byte) []byte {
	return lp(lp(nil, []byte(Protocol+"/session/request")), sessionID)
}

// SessionResponseAAD binds a gateway-to-client frame to its session and direction.
func SessionResponseAAD(sessionID []byte) []byte {
	return lp(lp(nil, []byte(Protocol+"/session/response")), sessionID)
}
