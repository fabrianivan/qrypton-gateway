// Command qgw is a post-quantum API gateway built on qrypton, together with the tools
// needed to try it: key generation, an echo upstream, a client and a local tunnel.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"

	"github.com/fabrianivan/qrypton-gateway/client"
	"github.com/fabrianivan/qrypton-gateway/internal/config"
	"github.com/fabrianivan/qrypton-gateway/internal/echo"
	"github.com/fabrianivan/qrypton-gateway/internal/gateway"
	"github.com/fabrianivan/qrypton-gateway/internal/tunnel"
	"github.com/fabrianivan/qrypton-gateway/keys"
	"github.com/fabrianivan/qrypton-gateway/wire"
)

const usage = `qgw - post-quantum API gateway built on qrypton

Usage:
  qgw init    -dir DIR                 create demo keys and a gateway configuration
  qgw keygen  -id NAME -out DIR        create one identity (NAME.key.json, NAME.pub.json)
  qgw serve   -config FILE             run the gateway
  qgw echo    -listen ADDR             run the echo upstream
  qgw call    [flags] PATH             send a request through the gateway
  qgw tunnel  [flags]                  local plaintext door to the gateway (curl, Postman)
  qgw pin     -gateway URL -out FILE   fetch the gateway's public keys for pinning
  qgw version

Run "qgw COMMAND -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	commands := map[string]func([]string) error{
		"init":   runInit,
		"keygen": runKeygen,
		"serve":  runServe,
		"echo":   runEcho,
		"call":   runCall,
		"tunnel": runTunnel,
		"pin":    runPin,
		"version": func([]string) error {
			fmt.Printf("qgw (qrypton %s, protocol %s)\n", qrypton.Version(), wire.Protocol)
			return nil
		},
	}
	run, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		if os.Args[1] == "help" || os.Args[1] == "-h" || os.Args[1] == "--help" {
			return
		}
		os.Exit(2)
	}
	if err := run(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "qgw:", err)
		os.Exit(1)
	}
}

// harden disables core dumps before any secret key is loaded or generated.
func harden() error {
	if err := qrypton.HardenProcess(); err != nil {
		return fmt.Errorf("could not disable core dumps: %w", err)
	}
	return nil
}

func withRng(fn func(rng *qrypton.Rng) error) error {
	rng, err := qrypton.NewRng()
	if err != nil {
		return err
	}
	defer rng.Close()
	return fn(rng)
}

// createIdentity generates an identity and writes its two files into dir.
func createIdentity(id, dir string, rng *qrypton.Rng) (*keys.Public, error) {
	identity, err := keys.Generate(id, rng)
	if err != nil {
		return nil, err
	}
	defer identity.Close()
	if err := identity.Save(filepath.Join(dir, id+".key.json")); err != nil {
		return nil, err
	}
	pub, err := identity.Public()
	if err != nil {
		return nil, err
	}
	if err := pub.Save(filepath.Join(dir, id+".pub.json")); err != nil {
		return nil, err
	}
	return pub, nil
}

func printFingerprints(pub *keys.Public) {
	fmt.Printf("  %-8s signing key  %s\n", pub.ID, hex.EncodeToString(pub.VerifyingKeyFingerprint))
	fmt.Printf("  %-8s KEM key      %s\n", "", hex.EncodeToString(pub.KemPublicKeyFingerprint))
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	id := fs.String("id", "", "identity name, for example gateway or alice")
	out := fs.String("out", "keys", "directory to write NAME.key.json and NAME.pub.json to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("keygen: -id is required")
	}
	if err := harden(); err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	return withRng(func(rng *qrypton.Rng) error {
		pub, err := createIdentity(*id, *out, rng)
		if err != nil {
			return err
		}
		fmt.Printf("Wrote %s and %s. SHA3-256 fingerprints:\n", filepath.Join(*out, *id+".key.json"), filepath.Join(*out, *id+".pub.json"))
		printFingerprints(pub)
		return nil
	})
}

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", "demo", "directory to create")
	listen := fs.String("listen", "127.0.0.1:8443", "address the gateway will listen on")
	upstream := fs.String("upstream", "http://127.0.0.1:9001", "base URL of the upstream behind the gateway")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := harden(); err != nil {
		return err
	}
	keyDir := filepath.Join(*dir, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return err
	}
	configPath := filepath.Join(*dir, "gateway.json")
	if _, err := os.Stat(configPath); err == nil {
		return fmt.Errorf("init: %s already exists", configPath)
	}

	fmt.Println("Generating hybrid key pairs (X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87). SHA3-256 fingerprints:")
	err := withRng(func(rng *qrypton.Rng) error {
		for _, id := range []string{"gateway", "alice", "bob"} {
			pub, err := createIdentity(id, keyDir, rng)
			if err != nil {
				return err
			}
			printFingerprints(pub)
		}
		return nil
	})
	if err != nil {
		return err
	}

	cfg := config.Config{
		Listen:                 *listen,
		KeyFile:                "keys/gateway.key.json",
		MaxBodyBytes:           config.DefaultMaxBodyBytes,
		ClockSkewSeconds:       config.DefaultClockSkew,
		UpstreamTimeoutSeconds: config.DefaultUpstreamTimeout,
		PreAuthRateLimit:       &config.RateLimit{RPS: 50, Burst: 100},
		Session: config.Session{
			IdleTimeoutSeconds: config.DefaultIdleTimeout,
			MaxSessions:        config.DefaultMaxSessions,
			MaxPerClient:       config.DefaultMaxPerClient,
			RatchetEvery:       4,
		},
		Clients: []config.Client{
			{ID: "alice", PublicFile: "keys/alice.pub.json", RateLimit: &config.RateLimit{RPS: 20, Burst: 40}},
			{ID: "bob", PublicFile: "keys/bob.pub.json", RateLimit: &config.RateLimit{RPS: 5, Burst: 10}},
		},
		Routes: []config.Route{
			{Prefix: "/api/echo", Upstream: *upstream, StripPrefix: true},
			{Prefix: "/api/admin", Upstream: *upstream, Methods: []string{"GET"}, Clients: []string{"alice"}},
		},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("\nWrote %s. Routes:\n", configPath)
	fmt.Printf("  /api/echo   -> %s (prefix stripped, alice and bob)\n", *upstream)
	fmt.Printf("  /api/admin  -> %s (GET only, alice only)\n", *upstream)
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "demo/gateway.json", "gateway configuration file")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file; serve HTTPS when set together with -tls-key")
	tlsKey := fs.String("tls-key", "", "TLS private key file")
	jsonLog := fs.Bool("log-json", false, "write logs as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("serve: -tls-cert and -tls-key must be given together")
	}
	if err := harden(); err != nil {
		return err
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	var handler slog.Handler = slog.NewTextHandler(os.Stderr, nil)
	if *jsonLog {
		handler = slog.NewJSONHandler(os.Stderr, nil)
	}
	logger := slog.New(handler)

	gw, err := gateway.New(cfg, gateway.Options{Logger: logger})
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      cfg.UpstreamTimeout() + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}

	pub := gw.Public()
	logger.Info("gateway starting",
		"listen", cfg.Listen,
		"tls", *tlsCert != "",
		"qrypton", qrypton.Version(),
		"clients", len(cfg.Clients),
		"routes", len(cfg.Routes),
		"signing_key_fingerprint", hex.EncodeToString(pub.VerifyingKeyFingerprint),
		"kem_key_fingerprint", hex.EncodeToString(pub.KemPublicKeyFingerprint))

	serveErr := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			serveErr <- srv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			serveErr <- srv.ListenAndServe()
		}
	}()
	err = waitAndShutdown(srv, serveErr)
	gw.Close()
	return err
}

// waitAndShutdown blocks until the server fails or the process is asked to stop,
// then lets requests in flight finish.
func waitAndShutdown(srv *http.Server, serveErr <-chan error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	return nil
}

func runEcho(args []string) error {
	fs := flag.NewFlagSet("echo", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:9001", "address to listen on")
	name := fs.String("name", "echo", "name reported in responses")
	if err := fs.Parse(args); err != nil {
		return err
	}
	srv := &http.Server{Addr: *listen, Handler: echo.Handler(*name), ReadHeaderTimeout: 5 * time.Second}
	fmt.Fprintf(os.Stderr, "echo upstream %q listening on http://%s\n", *name, *listen)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()
	return waitAndShutdown(srv, serveErr)
}

// clientFlags are the flags every command that talks to the gateway shares.
type clientFlags struct {
	gateway    *string
	key        *string
	gatewayPub *string
}

func addClientFlags(fs *flag.FlagSet) clientFlags {
	return clientFlags{
		gateway:    fs.String("gateway", "http://127.0.0.1:8443", "base URL of the gateway"),
		key:        fs.String("key", "demo/keys/alice.key.json", "the caller's identity file"),
		gatewayPub: fs.String("gateway-pub", "demo/keys/gateway.pub.json", "the gateway's pinned public keys"),
	}
}

func (f clientFlags) open() (*client.Client, *keys.Identity, error) {
	if err := harden(); err != nil {
		return nil, nil, err
	}
	identity, err := keys.LoadIdentity(*f.key)
	if err != nil {
		return nil, nil, err
	}
	pub, err := keys.LoadPublic(*f.gatewayPub)
	if err != nil {
		identity.Close()
		return nil, nil, err
	}
	c, err := client.New(client.Config{GatewayURL: *f.gateway, Identity: identity, Gateway: pub})
	if err != nil {
		identity.Close()
		return nil, nil, err
	}
	return c, identity, nil
}

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

func runCall(args []string) error {
	fs := flag.NewFlagSet("call", flag.ContinueOnError)
	cf := addClientFlags(fs)
	method := fs.String("X", "GET", "HTTP method")
	data := fs.String("d", "", "request body")
	var headers headerFlags
	fs.Var(&headers, "H", `request header "Name: value" (repeatable)`)
	session := fs.Bool("session", false, "use a PQ Double Ratchet session instead of one envelope per request")
	count := fs.Int("n", 1, "number of times to send the request")
	ratchetEvery := fs.Int("ratchet-every", 0, "in session mode, take a client KEM ratchet step every N requests")
	include := fs.Bool("i", false, "print response headers")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: qgw call [flags] PATH")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("call: exactly one PATH is required, after the flags")
	}
	req := &client.Request{Method: *method, Path: fs.Arg(0), Header: http.Header{}, Body: []byte(*data)}
	for _, h := range headers {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			return fmt.Errorf("call: header %q is not in \"Name: value\" form", h)
		}
		req.Header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}

	c, identity, err := cf.open()
	if err != nil {
		return err
	}
	defer identity.Close()
	defer c.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var s *client.Session
	if *session {
		started := time.Now()
		if s, err = c.OpenSession(ctx); err != nil {
			return err
		}
		s.RatchetEvery = *ratchetEvery
		defer s.Close(context.Background())
		fmt.Fprintf(os.Stderr, "session %s opened in %s\n", s.ID()[:16], time.Since(started).Round(10*time.Microsecond))
	}

	for n := 0; n < *count; n++ {
		started := time.Now()
		var resp *client.Response
		if s != nil {
			resp, err = s.Do(ctx, req)
		} else {
			resp, err = c.Do(ctx, req)
		}
		if err != nil {
			return err
		}
		line := fmt.Sprintf("HTTP %d from %s in %s", resp.Status, resp.Source, time.Since(started).Round(10*time.Microsecond))
		if s != nil {
			epoch, _ := s.Epoch()
			line += fmt.Sprintf(" (session epoch %d)", epoch)
		}
		fmt.Fprintln(os.Stderr, line)
		if *include {
			_ = resp.Header.Write(os.Stderr)
			fmt.Fprintln(os.Stderr)
		}
		os.Stdout.Write(resp.Body)
		if len(resp.Body) > 0 && resp.Body[len(resp.Body)-1] != '\n' {
			fmt.Println()
		}
	}
	return nil
}

func runTunnel(args []string) error {
	fs := flag.NewFlagSet("tunnel", flag.ContinueOnError)
	cf := addClientFlags(fs)
	listen := fs.String("listen", "127.0.0.1:9090", "local address to accept plain HTTP on")
	mode := fs.String("mode", tunnel.ModeEnvelope, "how to reach the gateway: envelope or session")
	ratchetEvery := fs.Int("ratchet-every", 0, "in session mode, take a client KEM ratchet step every N requests")
	maxBody := fs.Int64("max-body", config.DefaultMaxBodyBytes, "largest request body to accept, in bytes")
	allowRemote := fs.Bool("allow-remote", false, "allow a non-loopback listen address (anyone who can reach it acts as this identity)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*allowRemote && !isLoopback(*listen) {
		return fmt.Errorf("tunnel: %s is not a loopback address; pass -allow-remote if that is intended", *listen)
	}
	c, identity, err := cf.open()
	if err != nil {
		return err
	}
	defer identity.Close()
	defer c.Close()

	t, err := tunnel.New(c, tunnel.Config{Mode: *mode, MaxBody: *maxBody, RatchetEvery: *ratchetEvery, AllowRemote: *allowRemote})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *listen, Handler: t, ReadHeaderTimeout: 5 * time.Second}
	fmt.Fprintf(os.Stderr, "tunnel for %q listening on http://%s -> %s (%s mode)\n", identity.ID, *listen, *cf.gateway, *mode)
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.ListenAndServe() }()
	err = waitAndShutdown(srv, serveErr)
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t.Close(closeCtx)
	return err
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runPin(args []string) error {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	gatewayURL := fs.String("gateway", "http://127.0.0.1:8443", "base URL of the gateway")
	out := fs.String("out", "gateway.pub.json", "file to write the gateway's public keys to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	httpClient := &http.Client{Timeout: 15 * time.Second}
	res, err := httpClient.Get(strings.TrimRight(*gatewayURL, "/") + wire.PathWellKnown)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("pin: the gateway answered %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	var doc struct {
		Gateway *keys.Public `json:"gateway"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("pin: %w", err)
	}
	if doc.Gateway == nil {
		return errors.New("pin: the document holds no gateway keys")
	}
	if err := doc.Gateway.Save(*out); err != nil {
		return err
	}
	fmt.Printf("Wrote %s. SHA3-256 fingerprints:\n", *out)
	printFingerprints(doc.Gateway)
	fmt.Println("This document is not authenticated. Compare the fingerprints with the gateway operator's before trusting the file.")
	return nil
}
