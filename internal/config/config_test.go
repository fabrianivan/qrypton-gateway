package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `{
  "listen": "127.0.0.1:8443",
  "key_file": "keys/gateway.key.json",
  "clients": [
    {"id": "alice", "public_file": "keys/alice.pub.json", "rate_limit": {"rps": 5, "burst": 10}},
    {"id": "bob", "public_file": "/abs/bob.pub.json"}
  ],
  "routes": [
    {"prefix": "/api/echo/", "upstream": "http://127.0.0.1:9001", "strip_prefix": true},
    {"prefix": "/api/admin", "upstream": "http://127.0.0.1:9001/base", "methods": ["get"], "clients": ["alice"]}
  ]
}`

func load(t *testing.T, content string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoadAppliesDefaultsAndResolvesPaths(t *testing.T) {
	cfg, err := load(t, sample)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MaxBodyBytes != DefaultMaxBodyBytes || cfg.ClockSkewSeconds != DefaultClockSkew ||
		cfg.Session.MaxPerClient != DefaultMaxPerClient || cfg.Session.RatchetEvery != DefaultRatchetEvery {
		t.Errorf("defaults were not applied: %+v", cfg)
	}
	if !filepath.IsAbs(cfg.KeyFile) || !strings.HasSuffix(cfg.KeyFile, filepath.Join("keys", "gateway.key.json")) {
		t.Errorf("key_file was not resolved against the config directory: %s", cfg.KeyFile)
	}
	if cfg.Clients[1].PublicFile != "/abs/bob.pub.json" {
		t.Errorf("an absolute path was rewritten: %s", cfg.Clients[1].PublicFile)
	}
	if cfg.Routes[0].Prefix != "/api/echo" {
		t.Errorf("trailing slash was kept on a prefix: %q", cfg.Routes[0].Prefix)
	}
	if cfg.Routes[1].Methods[0] != "GET" || cfg.Routes[1].UpstreamURL.Path != "/base" {
		t.Errorf("route was not normalised: %+v", cfg.Routes[1])
	}
}

func TestLoadRejectsBadConfigurations(t *testing.T) {
	cases := map[string][2]string{
		"unknown field":          {`"listen": "127.0.0.1:8443"`, `"listen": "127.0.0.1:8443", "debug": true`},
		"missing listen":         {`"listen": "127.0.0.1:8443",`, ``},
		"duplicate client":       {`"id": "bob"`, `"id": "alice"`},
		"invalid client id":      {`"id": "bob"`, `"id": "bo b"`},
		"unregistered client":    {`"clients": ["alice"]`, `"clients": ["carol"]`},
		"unsupported method":     {`"methods": ["get"]`, `"methods": ["TRACE"]`},
		"relative prefix":        {`"prefix": "/api/admin"`, `"prefix": "api/admin"`},
		"duplicate prefix":       {`"prefix": "/api/admin"`, `"prefix": "/api/echo"`},
		"upstream scheme":        {`"upstream": "http://127.0.0.1:9001/base"`, `"upstream": "ftp://127.0.0.1"`},
		"upstream credentials":   {`"upstream": "http://127.0.0.1:9001/base"`, `"upstream": "http://u:p@127.0.0.1"`},
		"upstream query":         {`"upstream": "http://127.0.0.1:9001/base"`, `"upstream": "http://127.0.0.1/?x=1"`},
		"zero rate limit":        {`"rate_limit": {"rps": 5, "burst": 10}`, `"rate_limit": {"rps": 0, "burst": 10}`},
		"missing client pubfile": {`"public_file": "/abs/bob.pub.json"`, `"public_file": ""`},
	}
	for name, edit := range cases {
		if !strings.Contains(sample, edit[0]) {
			t.Fatalf("%s: the sample does not contain %q", name, edit[0])
		}
		if _, err := load(t, strings.Replace(sample, edit[0], edit[1], 1)); err == nil {
			t.Errorf("%s: configuration accepted", name)
		}
	}
	if _, err := load(t, strings.Replace(sample, `"listen"`, `"max_body_bytes": 99999999999, "listen"`, 1)); err == nil {
		t.Error("oversized max_body_bytes accepted")
	}
}
