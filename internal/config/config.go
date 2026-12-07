// Package config loads and validates the gateway configuration file.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fabrianivan/qrypton-gateway/keys"
)

// RateLimit is a token bucket: RPS tokens per second, up to Burst at once.
type RateLimit struct {
	RPS   float64 `json:"rps"`
	Burst int     `json:"burst"`
}

// Client registers one caller. PublicFile holds its verifying key and KEM public key.
type Client struct {
	ID         string     `json:"id"`
	PublicFile string     `json:"public_file"`
	RateLimit  *RateLimit `json:"rate_limit,omitempty"`
}

// Route maps a path prefix to an upstream.
type Route struct {
	// Prefix is matched on whole path segments: "/api/echo" matches "/api/echo" and
	// "/api/echo/x" but not "/api/echoes".
	Prefix string `json:"prefix"`
	// Upstream is the base URL requests are forwarded to.
	Upstream string `json:"upstream"`
	// StripPrefix removes Prefix from the path before forwarding.
	StripPrefix bool `json:"strip_prefix,omitempty"`
	// Methods limits the allowed HTTP methods; empty means all supported methods.
	Methods []string `json:"methods,omitempty"`
	// Clients limits which registered clients may use the route; empty means all.
	Clients []string `json:"clients,omitempty"`

	UpstreamURL *url.URL `json:"-"`
}

// Session tunes PQ Double Ratchet sessions.
type Session struct {
	// IdleTimeoutSeconds drops a session that has not carried a frame for this long.
	IdleTimeoutSeconds int `json:"idle_timeout_seconds,omitempty"`
	// MaxSessions caps the sessions the gateway keeps in total.
	MaxSessions int `json:"max_sessions,omitempty"`
	// MaxPerClient caps the sessions a single client may hold.
	MaxPerClient int `json:"max_per_client,omitempty"`
	// RatchetEvery makes the gateway take a KEM ratchet step on every Nth response of
	// a session, which heals the session after a key compromise. Zero selects the
	// default; a negative value disables gateway-initiated steps.
	RatchetEvery int `json:"ratchet_every,omitempty"`
}

// Config is the gateway configuration. Relative file paths are resolved against the
// directory of the configuration file.
type Config struct {
	Listen                 string     `json:"listen"`
	KeyFile                string     `json:"key_file"`
	MaxBodyBytes           int64      `json:"max_body_bytes,omitempty"`
	ClockSkewSeconds       int        `json:"clock_skew_seconds,omitempty"`
	UpstreamTimeoutSeconds int        `json:"upstream_timeout_seconds,omitempty"`
	PreAuthRateLimit       *RateLimit `json:"pre_auth_rate_limit,omitempty"`
	Session                Session    `json:"session,omitempty"`
	Clients                []Client   `json:"clients"`
	Routes                 []Route    `json:"routes"`
}

// Defaults applied by Validate.
const (
	DefaultMaxBodyBytes    = 1 << 20
	DefaultClockSkew       = 30
	DefaultUpstreamTimeout = 15
	DefaultIdleTimeout     = 300
	DefaultMaxSessions     = 1024
	DefaultMaxPerClient    = 8
	DefaultRatchetEvery    = 32
	// MaxBodyLimit keeps a request well inside qrypton's 64 MiB envelope payload cap
	// once the body is base64-encoded inside the request record.
	MaxBodyLimit = 32 << 20
)

var supportedMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"PATCH": true, "DELETE": true, "OPTIONS": true,
}

// Load reads, resolves and validates a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", path, err)
	}
	dir := filepath.Dir(path)
	c.KeyFile = resolve(dir, c.KeyFile)
	for i := range c.Clients {
		c.Clients[i].PublicFile = resolve(dir, c.Clients[i].PublicFile)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return &c, nil
}

func resolve(dir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// Validate fills in defaults and rejects configurations the gateway cannot run.
func (c *Config) Validate() error {
	if c.Listen == "" {
		return errors.New("listen is required")
	}
	if c.KeyFile == "" {
		return errors.New("key_file is required")
	}
	if c.MaxBodyBytes == 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if c.MaxBodyBytes < 0 || c.MaxBodyBytes > MaxBodyLimit {
		return fmt.Errorf("max_body_bytes must be between 1 and %d", MaxBodyLimit)
	}
	if c.ClockSkewSeconds == 0 {
		c.ClockSkewSeconds = DefaultClockSkew
	}
	if c.ClockSkewSeconds < 0 || c.ClockSkewSeconds > 3600 {
		return errors.New("clock_skew_seconds must be between 1 and 3600")
	}
	if c.UpstreamTimeoutSeconds == 0 {
		c.UpstreamTimeoutSeconds = DefaultUpstreamTimeout
	}
	if c.UpstreamTimeoutSeconds < 0 {
		return errors.New("upstream_timeout_seconds must be positive")
	}
	if err := checkLimit("pre_auth_rate_limit", c.PreAuthRateLimit); err != nil {
		return err
	}

	s := &c.Session
	if s.IdleTimeoutSeconds == 0 {
		s.IdleTimeoutSeconds = DefaultIdleTimeout
	}
	if s.MaxSessions == 0 {
		s.MaxSessions = DefaultMaxSessions
	}
	if s.MaxPerClient == 0 {
		s.MaxPerClient = DefaultMaxPerClient
	}
	if s.RatchetEvery == 0 {
		s.RatchetEvery = DefaultRatchetEvery
	}
	if s.IdleTimeoutSeconds < 0 || s.MaxSessions < 0 || s.MaxPerClient < 0 {
		return errors.New("session limits must be positive")
	}

	if len(c.Clients) == 0 {
		return errors.New("at least one client is required")
	}
	known := make(map[string]bool, len(c.Clients))
	for _, cl := range c.Clients {
		if !keys.ValidID(cl.ID) {
			return fmt.Errorf("client id %q is invalid", cl.ID)
		}
		if known[cl.ID] {
			return fmt.Errorf("client %q is registered twice", cl.ID)
		}
		known[cl.ID] = true
		if cl.PublicFile == "" {
			return fmt.Errorf("client %q: public_file is required", cl.ID)
		}
		if err := checkLimit("client "+cl.ID+": rate_limit", cl.RateLimit); err != nil {
			return err
		}
	}

	if len(c.Routes) == 0 {
		return errors.New("at least one route is required")
	}
	seen := make(map[string]bool, len(c.Routes))
	for i := range c.Routes {
		r := &c.Routes[i]
		if !strings.HasPrefix(r.Prefix, "/") {
			return fmt.Errorf("route %q: prefix must start with /", r.Prefix)
		}
		if r.Prefix != "/" {
			r.Prefix = strings.TrimRight(r.Prefix, "/")
		}
		if seen[r.Prefix] {
			return fmt.Errorf("route %q is defined twice", r.Prefix)
		}
		seen[r.Prefix] = true

		u, err := url.Parse(r.Upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("route %q: upstream must be an http or https URL", r.Prefix)
		}
		if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("route %q: upstream must not carry credentials, a query or a fragment", r.Prefix)
		}
		r.UpstreamURL = u

		for j, m := range r.Methods {
			m = strings.ToUpper(m)
			if !supportedMethods[m] {
				return fmt.Errorf("route %q: unsupported method %q", r.Prefix, m)
			}
			r.Methods[j] = m
		}
		for _, id := range r.Clients {
			if !known[id] {
				return fmt.Errorf("route %q: client %q is not registered", r.Prefix, id)
			}
		}
	}
	return nil
}

func checkLimit(name string, l *RateLimit) error {
	if l == nil {
		return nil
	}
	if l.RPS <= 0 || l.Burst <= 0 {
		return fmt.Errorf("%s: rps and burst must be positive", name)
	}
	return nil
}

// ClockSkew is the accepted difference between a sender's clock and the gateway's.
func (c *Config) ClockSkew() time.Duration {
	return time.Duration(c.ClockSkewSeconds) * time.Second
}

// UpstreamTimeout bounds one forwarded request.
func (c *Config) UpstreamTimeout() time.Duration {
	return time.Duration(c.UpstreamTimeoutSeconds) * time.Second
}

// IdleTimeout is how long an unused session is kept.
func (s Session) IdleTimeout() time.Duration {
	return time.Duration(s.IdleTimeoutSeconds) * time.Second
}
