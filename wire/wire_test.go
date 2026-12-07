package wire

import (
	"bytes"
	"strings"
	"testing"
)

func TestAssociatedDataIsUnambiguous(t *testing.T) {
	digest := Digest([]byte("request"))
	session := bytes.Repeat([]byte{7}, 32)
	values := map[string][]byte{
		"envelope request":                EnvelopeRequestAAD("alice", 1000),
		"envelope request, other client":  EnvelopeRequestAAD("bob", 1000),
		"envelope request, other time":    EnvelopeRequestAAD("alice", 1001),
		"envelope response":               EnvelopeResponseAAD("alice", digest),
		"envelope response, other digest": EnvelopeResponseAAD("alice", Digest([]byte("other"))),
		"handshake":                       SessionContext("alice", 1000),
		"handshake, other client":         SessionContext("bob", 1000),
		"handshake, other time":           SessionContext("alice", 1001),
		"session request":                 SessionRequestAAD(session),
		"session response":                SessionResponseAAD(session),
		"session request, other session":  SessionRequestAAD(bytes.Repeat([]byte{8}, 32)),
	}
	seen := make(map[string]string)
	for name, value := range values {
		if other, dup := seen[string(value)]; dup {
			t.Errorf("%q and %q produce the same associated data", name, other)
		}
		seen[string(value)] = name
	}

	// Length prefixes keep a client identifier from borrowing bytes from the next field.
	if bytes.Equal(EnvelopeRequestAAD("ab", 0x6300000000000000), EnvelopeRequestAAD("abc", 0)) {
		t.Error("the client identifier and the timestamp can be confused")
	}
	// The handshake context has to fit qrypton's 255-byte limit for any valid client.
	if n := len(SessionContext(strings.Repeat("a", 64), 1<<62)); n > 255 {
		t.Errorf("handshake context is %d bytes, over qrypton's 255-byte limit", n)
	}
}

func TestRequestValidate(t *testing.T) {
	id, err := NewRequestID()
	if err != nil || !ValidRequestID(id) {
		t.Fatalf("NewRequestID: %q, %v", id, err)
	}
	valid := Request{V: Version, ID: id, Method: "GET", Path: "/x"}
	if err := valid.Validate(); err != nil {
		t.Errorf("valid request rejected: %v", err)
	}
	if err := (&Request{V: Version, ID: id, Op: OpClose}).Validate(); err != nil {
		t.Errorf("close request rejected: %v", err)
	}
	for name, edit := range map[string]func(*Request){
		"version":         func(r *Request) { r.V = 2 },
		"short id":        func(r *Request) { r.ID = "abc" },
		"uppercase id":    func(r *Request) { r.ID = strings.ToUpper(r.ID) },
		"unknown op":      func(r *Request) { r.Op = "shutdown" },
		"unknown method":  func(r *Request) { r.Method = "CONNECT" },
		"lowercase verb":  func(r *Request) { r.Method = "get" },
		"relative path":   func(r *Request) { r.Path = "x" },
		"absolute URL":    func(r *Request) { r.Path = "http://evil.example/x" },
		"empty path":      func(r *Request) { r.Path = "" },
		"oversized path":  func(r *Request) { r.Path = "/" + strings.Repeat("a", MaxPathLen) },
		"missing method":  func(r *Request) { r.Method = "" },
		"missing request": func(r *Request) { *r = Request{} },
	} {
		r := valid
		edit(&r)
		if r.Validate() == nil {
			t.Errorf("%s: request accepted", name)
		}
	}
}

func TestParseTimestamp(t *testing.T) {
	if ms, ok := ParseTimestamp(FormatTimestamp(1765080000123)); !ok || ms != 1765080000123 {
		t.Errorf("round trip failed: %d %v", ms, ok)
	}
	for _, s := range []string{"", "0", "-5", "1.5", "abc", " 12", "12345678901234567", "0x10"} {
		if _, ok := ParseTimestamp(s); ok {
			t.Errorf("ParseTimestamp(%q) accepted", s)
		}
	}
}
