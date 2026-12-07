package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"

	"github.com/fabrianivan/qrypton-gateway/client"
	"github.com/fabrianivan/qrypton-gateway/internal/config"
	"github.com/fabrianivan/qrypton-gateway/internal/echo"
	"github.com/fabrianivan/qrypton-gateway/keys"
	"github.com/fabrianivan/qrypton-gateway/wire"
)

// clock is the wall clock plus an offset the tests can move forward.
type clock struct{ offset atomic.Int64 }

func (c *clock) Now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *clock) Advance(d time.Duration) { c.offset.Add(int64(d)) }

// harness is a gateway in front of an echo upstream, with three identities: alice and
// bob are registered clients, mallory holds valid keys the gateway has never heard of.
type harness struct {
	t      *testing.T
	gw     *Gateway
	srv    *httptest.Server
	up     *httptest.Server
	clock  *clock
	ids    map[string]*keys.Identity
	gwPub  *keys.Public
	rng    *qrypton.Rng
	client *http.Client
}

func newHarness(t *testing.T, mutate func(cfg *config.Config)) *harness {
	t.Helper()
	dir := t.TempDir()
	rng, err := qrypton.NewRng()
	if err != nil {
		t.Fatalf("NewRng: %v", err)
	}
	t.Cleanup(rng.Close)
	h := &harness{t: t, clock: &clock{}, ids: make(map[string]*keys.Identity), rng: rng}

	for _, id := range []string{"gateway", "alice", "bob", "mallory"} {
		identity, err := keys.Generate(id, rng)
		if err != nil {
			t.Fatalf("generate %s: %v", id, err)
		}
		t.Cleanup(identity.Close)
		if err := identity.Save(filepath.Join(dir, id+".key.json")); err != nil {
			t.Fatalf("save %s: %v", id, err)
		}
		pub, err := identity.Public()
		if err != nil {
			t.Fatalf("public %s: %v", id, err)
		}
		if err := pub.Save(filepath.Join(dir, id+".pub.json")); err != nil {
			t.Fatalf("save public %s: %v", id, err)
		}
		h.ids[id] = identity
	}

	h.up = httptest.NewServer(echo.Handler("echo"))
	t.Cleanup(h.up.Close)

	cfg := &config.Config{
		Listen:  "127.0.0.1:0",
		KeyFile: filepath.Join(dir, "gateway.key.json"),
		Clients: []config.Client{
			{ID: "alice", PublicFile: filepath.Join(dir, "alice.pub.json")},
			{ID: "bob", PublicFile: filepath.Join(dir, "bob.pub.json")},
		},
		Routes: []config.Route{
			{Prefix: "/api/echo", Upstream: h.up.URL, StripPrefix: true},
			{Prefix: "/api/admin", Upstream: h.up.URL, Methods: []string{"GET"}, Clients: []string{"alice"}},
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	gw, err := New(cfg, Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: h.clock.Now})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.gw = gw
	h.gwPub = gw.Public()
	h.srv = httptest.NewServer(gw.Handler())
	h.client = h.srv.Client()
	t.Cleanup(func() {
		h.srv.Close()
		gw.Close()
	})
	return h
}

// as returns a gateway client that acts as the named identity.
func (h *harness) as(id string) *client.Client {
	h.t.Helper()
	c, err := client.New(client.Config{
		GatewayURL: h.srv.URL,
		Identity:   h.ids[id],
		Gateway:    h.gwPub,
		HTTPClient: h.client,
		Now:        h.clock.Now,
	})
	if err != nil {
		h.t.Fatalf("client %s: %v", id, err)
	}
	h.t.Cleanup(c.Close)
	return c
}

func (h *harness) nowMillis() int64 { return h.clock.Now().UnixMilli() }

// record builds the plaintext of a request.
func (h *harness) record(method, path string, body []byte) []byte {
	h.t.Helper()
	id, err := wire.NewRequestID()
	if err != nil {
		h.t.Fatal(err)
	}
	record, err := json.Marshal(wire.Request{V: wire.Version, ID: id, Method: method, Path: path, Body: body})
	if err != nil {
		h.t.Fatal(err)
	}
	return record
}

// seal builds a request envelope signed by signer, for the given recipient key, that
// claims to come from claimedID at time ts.
func (h *harness) seal(signer *keys.Identity, claimedID string, ts int64, recipientKem []byte, record []byte) []byte {
	h.t.Helper()
	envelope, err := qrypton.SealAuthenticated(signer.Sig, recipientKem, record, wire.EnvelopeRequestAAD(claimedID, ts), h.rng)
	if err != nil {
		h.t.Fatalf("seal: %v", err)
	}
	return envelope
}

type rawResult struct {
	status int
	code   string
	header http.Header
	body   []byte
}

// post sends raw bytes to the gateway, the way an attacker on the network could.
func (h *harness) post(path, media, clientID, timestamp string, body []byte) rawResult {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	if media != "" {
		req.Header.Set("Content-Type", media)
	}
	if clientID != "" {
		req.Header.Set(wire.HeaderClient, clientID)
	}
	if timestamp != "" {
		req.Header.Set(wire.HeaderTimestamp, timestamp)
	}
	res, err := h.client.Do(req)
	if err != nil {
		h.t.Fatalf("post %s: %v", path, err)
	}
	defer res.Body.Close()
	payload, err := io.ReadAll(res.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	out := rawResult{status: res.StatusCode, header: res.Header, body: payload}
	if res.StatusCode != http.StatusOK {
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(payload, &refusal)
		out.code = refusal.Error
	}
	return out
}

func (h *harness) postEnvelope(clientID string, ts int64, envelope []byte) rawResult {
	h.t.Helper()
	return h.post(wire.PathEnvelope, wire.MediaEnvelope, clientID, wire.FormatTimestamp(ts), envelope)
}

func (r rawResult) expect(t *testing.T, what string, status int, code string) {
	t.Helper()
	if r.status != status || r.code != code {
		t.Errorf("%s: got %d %q, want %d %q", what, r.status, r.code, status, code)
	}
}

// report decodes what the echo upstream saw.
func report(t *testing.T, resp *client.Response) echo.Report {
	t.Helper()
	var rep echo.Report
	if err := json.Unmarshal(resp.Body, &rep); err != nil {
		t.Fatalf("response is not an echo report: %v (status %d, body %q)", err, resp.Status, resp.Body)
	}
	return rep
}

func expectGateway(t *testing.T, what string, resp *client.Response, err error, status int, code string) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: unexpected error: %v", what, err)
		return
	}
	if resp.Status != status || resp.Error != code || resp.Source != wire.SourceGateway {
		t.Errorf("%s: got %d %q from %s, want %d %q from gateway", what, resp.Status, resp.Error, resp.Source, status, code)
	}
}

func flip(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 0x01
	return out
}
