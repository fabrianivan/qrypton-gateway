package keys

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

func newRng(t *testing.T) *qrypton.Rng {
	t.Helper()
	rng, err := qrypton.NewRng()
	if err != nil {
		t.Fatalf("NewRng: %v", err)
	}
	t.Cleanup(rng.Close)
	return rng
}

func TestValidID(t *testing.T) {
	for _, id := range []string{"alice", "gateway-1", "svc.billing_v2", "A"} {
		if !ValidID(id) {
			t.Errorf("ValidID(%q) = false", id)
		}
	}
	for _, id := range []string{"", "-alice", "a b", "a/b", "../x", "é", strings.Repeat("a", 65), "a\nb"} {
		if ValidID(id) {
			t.Errorf("ValidID(%q) = true", id)
		}
	}
}

func TestIdentityRoundTrip(t *testing.T) {
	rng := newRng(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "alice.key.json")

	original, err := Generate("alice", rng)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if err := original.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode is %v, want 0600 (%v)", info.Mode().Perm(), err)
	}
	if err := original.Save(path); err == nil {
		t.Error("Save overwrote an existing key file")
	}

	loaded, err := LoadIdentity(path)
	if err != nil {
		t.Fatalf("LoadIdentity: %v", err)
	}
	defer loaded.Close()
	if loaded.ID != "alice" ||
		!bytes.Equal(loaded.Kem.PublicKey(), original.Kem.PublicKey()) ||
		!bytes.Equal(loaded.Sig.VerifyingKey(), original.Sig.VerifyingKey()) {
		t.Error("the loaded identity is not the saved one")
	}

	// The reloaded keys really are the same keys: what one seals, the other opens.
	envelope, err := qrypton.SealAuthenticated(original.Sig, original.Kem.PublicKey(), []byte("hello"), []byte("aad"), rng)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := qrypton.OpenAuthenticated(loaded.Sig.VerifyingKey(), loaded.Kem, envelope, []byte("aad"))
	if err != nil || string(plaintext) != "hello" {
		t.Errorf("reloaded keys could not open the envelope: %v", err)
	}

	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("LoadIdentity accepted a world-readable key file: %v", err)
	}
}

func TestLoadIdentityRejectsDamage(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, content := range map[string]string{
		"not-json":   "nope",
		"wrong-type": `{"type":"qgw-public","version":1,"id":"a","kem_seed":"","sig_seed":""}`,
		"bad-id":     `{"type":"qgw-identity","version":1,"id":"../a","kem_seed":"","sig_seed":""}`,
		"bad-base64": `{"type":"qgw-identity","version":1,"id":"a","kem_seed":"!!","sig_seed":"!!"}`,
		"short-seed": `{"type":"qgw-identity","version":1,"id":"a","kem_seed":"AAAA","sig_seed":"AAAA"}`,
	} {
		if _, err := LoadIdentity(write(name, content)); err == nil {
			t.Errorf("%s: LoadIdentity accepted the file", name)
		}
	}
}

func TestPublicRoundTripAndIntegrity(t *testing.T) {
	rng := newRng(t)
	identity, err := Generate("gateway", rng)
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Close()
	pub, err := identity.Public()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub.VerifyingKey) != qrypton.SigVerifyingKeyLen || len(pub.KemPublicKey) != qrypton.KemPublicKeyLen ||
		len(pub.VerifyingKeyFingerprint) != qrypton.FingerprintLen || len(pub.KemPublicKeyFingerprint) != qrypton.FingerprintLen {
		t.Fatalf("unexpected public key sizes")
	}

	path := filepath.Join(t.TempDir(), "gateway.pub.json")
	if err := pub.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPublic(path)
	if err != nil {
		t.Fatalf("LoadPublic: %v", err)
	}
	if loaded.ID != pub.ID || !bytes.Equal(loaded.VerifyingKey, pub.VerifyingKey) || !bytes.Equal(loaded.KemPublicKey, pub.KemPublicKey) {
		t.Error("the loaded public identity is not the saved one")
	}

	// A document whose keys were swapped for someone else's no longer matches its
	// fingerprints.
	other, err := Generate("other", rng)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	otherPub, _ := other.Public()
	var doc, otherDoc map[string]any
	raw, _ := json.Marshal(pub)
	otherRaw, _ := json.Marshal(otherPub)
	_ = json.Unmarshal(raw, &doc)
	_ = json.Unmarshal(otherRaw, &otherDoc)
	for _, field := range []string{"verifying_key", "kem_public_key"} {
		forged := map[string]any{}
		for k, v := range doc {
			forged[k] = v
		}
		forged[field] = otherDoc[field]
		data, _ := json.Marshal(forged)
		var p Public
		if err := json.Unmarshal(data, &p); err == nil {
			t.Errorf("a document with a swapped %s was accepted", field)
		}
	}

	if _, err := NewPublic("gateway", pub.VerifyingKey[:100], pub.KemPublicKey); err == nil {
		t.Error("NewPublic accepted a truncated verifying key")
	}
}

func TestRngPool(t *testing.T) {
	pool, err := NewRngPool(2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	done := make(chan []byte, 8)
	for n := 0; n < 8; n++ {
		go func() {
			buf := make([]byte, 32)
			_ = pool.Do(func(rng *qrypton.Rng) error { return rng.Fill(buf) })
			done <- buf
		}()
	}
	seen := make(map[string]bool)
	for n := 0; n < 8; n++ {
		buf := <-done
		if bytes.Equal(buf, make([]byte, 32)) || seen[string(buf)] {
			t.Fatalf("the pool returned empty or repeated random bytes")
		}
		seen[string(buf)] = true
	}
}
