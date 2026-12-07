// Package keys manages qrypton identities for the gateway and its clients: a hybrid
// KEM key pair (X25519 + ML-KEM-1024) to receive sealed messages, a hybrid signing key
// pair (Ed25519 + ML-DSA-87) to authenticate them, and the files both are stored in.
package keys

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"

	qrypton "github.com/code-alchemica/qrypton/bindings/go"
)

const (
	identityType = "qgw-identity"
	publicType   = "qgw-public"
	fileVersion  = 1
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidID reports whether id is usable as a gateway or client identifier.
func ValidID(id string) bool { return idPattern.MatchString(id) }

// Identity is a named pair of secret keys. The key material lives inside the native
// library behind opaque handles; Close wipes it.
type Identity struct {
	ID  string
	Kem *qrypton.KemSecretKey
	Sig *qrypton.SigningKey
}

type identityFile struct {
	Type    string `json:"type"`
	Version int    `json:"version"`
	ID      string `json:"id"`
	KemSeed string `json:"kem_seed"`
	SigSeed string `json:"sig_seed"`
}

// Generate creates a fresh identity.
func Generate(id string, rng *qrypton.Rng) (*Identity, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("keys: invalid id %q", id)
	}
	kem, err := qrypton.GenerateKemKeypair(rng)
	if err != nil {
		return nil, fmt.Errorf("keys: generate KEM key pair: %w", err)
	}
	sig, err := qrypton.GenerateSigningKeypair(rng)
	if err != nil {
		kem.Close()
		return nil, fmt.Errorf("keys: generate signing key pair: %w", err)
	}
	return &Identity{ID: id, Kem: kem, Sig: sig}, nil
}

// Close wipes the secret keys. The identity must not be used afterwards.
func (i *Identity) Close() {
	if i == nil {
		return
	}
	i.Kem.Close()
	i.Sig.Close()
}

// Public returns the shareable half of the identity.
func (i *Identity) Public() (*Public, error) {
	return NewPublic(i.ID, i.Sig.VerifyingKey(), i.Kem.PublicKey())
}

// Save writes the secret seeds to path with mode 0600. It refuses to overwrite an
// existing file so that a key is never replaced by accident.
//
// The seeds pass through the Go heap while they are encoded. That is acceptable for a
// test gateway; a production deployment should wrap them with a KMS or HSM instead.
func (i *Identity) Save(path string) error {
	kemSeed, err := i.Kem.ExportSeed()
	if err != nil {
		return fmt.Errorf("keys: export KEM seed: %w", err)
	}
	defer qrypton.SecureZero(kemSeed)
	sigSeed, err := i.Sig.ExportSeed()
	if err != nil {
		return fmt.Errorf("keys: export signing seed: %w", err)
	}
	defer qrypton.SecureZero(sigSeed)

	data, err := json.MarshalIndent(identityFile{
		Type:    identityType,
		Version: fileVersion,
		ID:      i.ID,
		KemSeed: base64.StdEncoding.EncodeToString(kemSeed),
		SigSeed: base64.StdEncoding.EncodeToString(sigSeed),
	}, "", "  ")
	if err != nil {
		return err
	}
	defer qrypton.SecureZero(data)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("keys: create %s: %w", path, err)
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return fmt.Errorf("keys: write %s: %w", path, err)
	}
	return f.Close()
}

// LoadIdentity reads an identity written by Save. On Unix-like systems the file must
// not be readable by group or others.
func LoadIdentity(path string) (*Identity, error) {
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("keys: %w", err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("keys: %s is readable by group or others (mode %04o); run chmod 600 on it", path, info.Mode().Perm())
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	defer qrypton.SecureZero(data)

	var f identityFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("keys: parse %s: %w", path, err)
	}
	if f.Type != identityType || f.Version != fileVersion {
		return nil, fmt.Errorf("keys: %s is not a version %d %s file", path, fileVersion, identityType)
	}
	if !ValidID(f.ID) {
		return nil, fmt.Errorf("keys: %s has an invalid id %q", path, f.ID)
	}
	kemSeed, err := base64.StdEncoding.DecodeString(f.KemSeed)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: kem_seed is not base64", path)
	}
	defer qrypton.SecureZero(kemSeed)
	sigSeed, err := base64.StdEncoding.DecodeString(f.SigSeed)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: sig_seed is not base64", path)
	}
	defer qrypton.SecureZero(sigSeed)

	kem, err := qrypton.KemSecretKeyFromSeed(kemSeed)
	if err != nil {
		return nil, fmt.Errorf("keys: %s: import KEM seed: %w", path, err)
	}
	sig, err := qrypton.SigningKeyFromSeed(sigSeed)
	if err != nil {
		kem.Close()
		return nil, fmt.Errorf("keys: %s: import signing seed: %w", path, err)
	}
	return &Identity{ID: f.ID, Kem: kem, Sig: sig}, nil
}

// Public is the shareable half of an identity. The fingerprints are the SHA3-256
// values qrypton computes, and are what an operator compares out of band.
type Public struct {
	ID                      string
	VerifyingKey            []byte // Ed25519 (32 B) || ML-DSA-87 (2592 B)
	KemPublicKey            []byte // X25519 (32 B) || ML-KEM-1024 (1568 B)
	VerifyingKeyFingerprint []byte
	KemPublicKeyFingerprint []byte
}

type publicFile struct {
	Type                    string `json:"type"`
	Version                 int    `json:"version"`
	ID                      string `json:"id"`
	VerifyingKey            string `json:"verifying_key"`
	KemPublicKey            string `json:"kem_public_key"`
	VerifyingKeyFingerprint string `json:"verifying_key_fingerprint"`
	KemPublicKeyFingerprint string `json:"kem_public_key_fingerprint"`
}

// NewPublic validates the two public keys and computes their fingerprints.
func NewPublic(id string, verifyingKey, kemPublicKey []byte) (*Public, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("keys: invalid id %q", id)
	}
	vkFP, err := qrypton.SigVerifyingKeyFingerprint(verifyingKey)
	if err != nil {
		return nil, fmt.Errorf("keys: verifying key of %q: %w", id, err)
	}
	kemFP, err := qrypton.KemPublicKeyFingerprint(kemPublicKey)
	if err != nil {
		return nil, fmt.Errorf("keys: KEM public key of %q: %w", id, err)
	}
	return &Public{
		ID:                      id,
		VerifyingKey:            bytes.Clone(verifyingKey),
		KemPublicKey:            bytes.Clone(kemPublicKey),
		VerifyingKeyFingerprint: vkFP,
		KemPublicKeyFingerprint: kemFP,
	}, nil
}

// MarshalJSON encodes the public identity in the on-disk and on-wire format.
func (p *Public) MarshalJSON() ([]byte, error) {
	return json.Marshal(publicFile{
		Type:                    publicType,
		Version:                 fileVersion,
		ID:                      p.ID,
		VerifyingKey:            base64.StdEncoding.EncodeToString(p.VerifyingKey),
		KemPublicKey:            base64.StdEncoding.EncodeToString(p.KemPublicKey),
		VerifyingKeyFingerprint: hex.EncodeToString(p.VerifyingKeyFingerprint),
		KemPublicKeyFingerprint: hex.EncodeToString(p.KemPublicKeyFingerprint),
	})
}

// UnmarshalJSON decodes and validates a public identity. Fingerprints stored in the
// document must match the keys next to them.
func (p *Public) UnmarshalJSON(data []byte) error {
	var f publicFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	if f.Type != publicType || f.Version != fileVersion {
		return fmt.Errorf("keys: not a version %d %s document", fileVersion, publicType)
	}
	vk, err := base64.StdEncoding.DecodeString(f.VerifyingKey)
	if err != nil {
		return errors.New("keys: verifying_key is not base64")
	}
	kemPK, err := base64.StdEncoding.DecodeString(f.KemPublicKey)
	if err != nil {
		return errors.New("keys: kem_public_key is not base64")
	}
	pub, err := NewPublic(f.ID, vk, kemPK)
	if err != nil {
		return err
	}
	if f.VerifyingKeyFingerprint != "" && f.VerifyingKeyFingerprint != hex.EncodeToString(pub.VerifyingKeyFingerprint) {
		return errors.New("keys: verifying_key_fingerprint does not match verifying_key")
	}
	if f.KemPublicKeyFingerprint != "" && f.KemPublicKeyFingerprint != hex.EncodeToString(pub.KemPublicKeyFingerprint) {
		return errors.New("keys: kem_public_key_fingerprint does not match kem_public_key")
	}
	*p = *pub
	return nil
}

// Save writes the public identity to path, replacing any previous file.
func (p *Public) Save(path string) error {
	raw, err := p.MarshalJSON()
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// LoadPublic reads a public identity written by Save.
func LoadPublic(path string) (*Public, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	var p Public
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("keys: parse %s: %w", path, err)
	}
	return &p, nil
}

// RngPool hands out qrypton RNG handles. A handle keeps mutable state and must not be
// used by two goroutines at once, so every randomized operation borrows one. The pool
// size also bounds how many such operations run in parallel.
type RngPool struct {
	ch chan *qrypton.Rng
}

// NewRngPool creates size health-tested RNG handles; size <= 0 means one per CPU.
func NewRngPool(size int) (*RngPool, error) {
	if size <= 0 {
		size = runtime.GOMAXPROCS(0)
	}
	p := &RngPool{ch: make(chan *qrypton.Rng, size)}
	for n := 0; n < size; n++ {
		rng, err := qrypton.NewRng()
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("keys: create RNG: %w", err)
		}
		p.ch <- rng
	}
	return p, nil
}

// Do runs fn with a borrowed RNG handle. fn must not keep the handle.
func (p *RngPool) Do(fn func(rng *qrypton.Rng) error) error {
	rng := <-p.ch
	defer func() { p.ch <- rng }()
	return fn(rng)
}

// Close frees the handles that are not currently borrowed. Call it once, at shutdown.
func (p *RngPool) Close() {
	for {
		select {
		case rng := <-p.ch:
			rng.Close()
		default:
			return
		}
	}
}
