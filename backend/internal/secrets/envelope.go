// Package secrets implements FlowPilot's cryptography:
//
//   - Envelope encryption of API keys at rest (AES-256-GCM, per-secret data
//     key wrapped by a rotatable master key). Format shared with the Python
//     workers (ai-workers/flowpilot_workers/crypto.py).
//   - Ed25519 signing of workflow definitions (signing.go).
//   - HMAC-SHA256 authentication of API<->worker job messages with
//     timestamp + nonce replay protection (jobauth.go).
package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
)

// EnvelopePrefix marks a v1 envelope.
const EnvelopePrefix = "fpenc:v1:"

// Keyring holds master keys (KEKs) by ID. One is active for new writes;
// older keys stay available for decryption until everything is re-wrapped.
//
// A Keyring may also hold one remote KEK (Vault Transit / AWS KMS, package
// kms); when present it is the active key and local keys are only kept to
// read old envelopes until `fpctl rewrap` has re-wrapped them.
type Keyring struct {
	keys   map[string][]byte
	remote map[string]kms.KEK
	active string
}

// kmsTimeout bounds every remote wrap/unwrap call.
const kmsTimeout = 10 * time.Second

// ParseKeyring parses "kid:base64key,kid2:base64key" (each key 32 bytes)
// and the active key ID. Generate a key with: openssl rand -base64 32
func ParseKeyring(spec, active string) (*Keyring, error) {
	return BuildKeyring(spec, active, nil)
}

// BuildKeyring is ParseKeyring plus an optional remote KEK, which becomes
// the active key. With a remote KEK the local spec may be empty.
func BuildKeyring(spec, active string, remote kms.KEK) (*Keyring, error) {
	kr := &Keyring{keys: map[string][]byte{}, remote: map[string]kms.KEK{}, active: active}
	if remote != nil {
		kr.remote[remote.ID()] = remote
		kr.active = remote.ID()
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kid, b64, ok := strings.Cut(part, ":")
		if !ok || kid == "" {
			return nil, errors.New("master key entries must be kid:base64key")
		}
		key, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("master key %q: invalid base64", kid)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("master key %q must be 32 bytes, got %d", kid, len(key))
		}
		kr.keys[kid] = key
	}
	if remote != nil {
		return kr, nil
	}
	if len(kr.keys) == 0 {
		return nil, errors.New("no master keys configured (FLOWPILOT_MASTER_KEYS)")
	}
	if kr.active == "" {
		return nil, errors.New("FLOWPILOT_ACTIVE_KEY_ID is required")
	}
	if _, ok := kr.keys[kr.active]; !ok {
		return nil, fmt.Errorf("active key %q not in keyring", kr.active)
	}
	return kr, nil
}

// ActiveID is the key id new envelopes are wrapped with.
func (k *Keyring) ActiveID() string { return k.active }

// KeyIDs lists every key id this keyring can unwrap (no key material).
func (k *Keyring) KeyIDs() []string {
	out := make([]string, 0, len(k.keys)+len(k.remote))
	for id := range k.keys {
		out = append(out, id)
	}
	for id := range k.remote {
		out = append(out, id)
	}
	return out
}

// EnvelopeKeyID returns the key id an envelope is wrapped with ("" if malformed).
func EnvelopeKeyID(s string) string {
	env, err := parse(s)
	if err != nil {
		return ""
	}
	return env.KID
}

// wrapActive wraps a DEK with the active key: local AES-GCM (wn+wk) or a
// remote KEK (wk = provider ciphertext, wn empty).
func (k *Keyring) wrapActive(env *envelope, dek []byte, aad string) error {
	label := []byte("fp-dek:" + k.active + ":" + aad)
	env.KID = k.active
	if r, ok := k.remote[k.active]; ok {
		ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
		defer cancel()
		wk, err := r.Wrap(ctx, dek, label)
		if err != nil {
			return err
		}
		env.WrapNonce, env.WrappedDEK = "", b64(wk)
		return nil
	}
	kek, err := gcm(k.keys[k.active])
	if err != nil {
		return err
	}
	wn, err := randBytes(kek.NonceSize())
	if err != nil {
		return err
	}
	env.WrapNonce, env.WrappedDEK = b64(wn), b64(kek.Seal(nil, wn, dek, label))
	return nil
}

type envelope struct {
	KID        string `json:"kid"`
	WrapNonce  string `json:"wn,omitempty"` // empty for remote (KMS) wrapping
	WrappedDEK string `json:"wk"`
	Nonce      string `json:"n"`
	Ciphertext string `json:"ct"`
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// Encrypt seals plaintext. aad binds the ciphertext to its context (e.g.
// "provider:<id>") so an envelope copied to another row fails to decrypt.
func (k *Keyring) Encrypt(plaintext []byte, aad string) (string, error) {
	dek, err := randBytes(32)
	if err != nil {
		return "", err
	}
	data, err := gcm(dek)
	if err != nil {
		return "", err
	}
	n, err := randBytes(data.NonceSize())
	if err != nil {
		return "", err
	}
	ct := data.Seal(nil, n, plaintext, []byte(aad))

	env := envelope{Nonce: b64(n), Ciphertext: b64(ct)}
	if err := k.wrapActive(&env, dek, aad); err != nil {
		return "", err
	}
	raw, _ := json.Marshal(env)
	return EnvelopePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func parse(s string) (*envelope, error) {
	if !strings.HasPrefix(s, EnvelopePrefix) {
		return nil, errors.New("not a FlowPilot v1 envelope")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, EnvelopePrefix))
	if err != nil {
		return nil, errors.New("malformed envelope")
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, errors.New("malformed envelope")
	}
	return &env, nil
}

func (k *Keyring) unwrap(env *envelope, aad string) ([]byte, error) {
	if r, ok := k.remote[env.KID]; ok {
		wk, err := base64.StdEncoding.DecodeString(env.WrappedDEK)
		if err != nil {
			return nil, errors.New("malformed envelope")
		}
		ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
		defer cancel()
		dek, err := r.Unwrap(ctx, wk, []byte("fp-dek:"+env.KID+":"+aad))
		if err != nil || len(dek) != 32 {
			return nil, errors.New("decryption failed")
		}
		return dek, nil
	}
	key, ok := k.keys[env.KID]
	if !ok {
		return nil, fmt.Errorf("unknown key id %q", env.KID)
	}
	kek, err := gcm(key)
	if err != nil {
		return nil, err
	}
	wn, err1 := base64.StdEncoding.DecodeString(env.WrapNonce)
	wk, err2 := base64.StdEncoding.DecodeString(env.WrappedDEK)
	if err1 != nil || err2 != nil {
		return nil, errors.New("malformed envelope")
	}
	dek, err := kek.Open(nil, wn, wk, []byte("fp-dek:"+env.KID+":"+aad))
	if err != nil {
		return nil, errors.New("decryption failed") // never leak details
	}
	return dek, nil
}

// Decrypt opens an envelope produced by Encrypt (Go or Python).
func (k *Keyring) Decrypt(s, aad string) ([]byte, error) {
	env, err := parse(s)
	if err != nil {
		return nil, err
	}
	dek, err := k.unwrap(env, aad)
	if err != nil {
		return nil, err
	}
	data, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	n, err1 := base64.StdEncoding.DecodeString(env.Nonce)
	ct, err2 := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err1 != nil || err2 != nil {
		return nil, errors.New("malformed envelope")
	}
	pt, err := data.Open(nil, n, ct, []byte(aad))
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return pt, nil
}

// Rewrap re-encrypts only the data key under the active master key
// (cheap key rotation: ciphertext and data key are unchanged).
func (k *Keyring) Rewrap(s, aad string) (string, error) { return k.rewrap(s, aad, false) }

// RewrapAlways re-wraps even when the envelope already names the active key
// id: after a Vault/AWS key rotation the kid is unchanged but the provider
// re-encrypts the data key under its newest key version.
func (k *Keyring) RewrapAlways(s, aad string) (string, error) { return k.rewrap(s, aad, true) }

func (k *Keyring) rewrap(s, aad string, always bool) (string, error) {
	env, err := parse(s)
	if err != nil {
		return "", err
	}
	if env.KID == k.active && !always {
		return s, nil
	}
	dek, err := k.unwrap(env, aad)
	if err != nil {
		return "", err
	}
	if err := k.wrapActive(env, dek, aad); err != nil {
		return "", err
	}
	raw, _ := json.Marshal(env)
	return EnvelopePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// KeyHint returns a masked hint such as "••••abcd" for display.
func KeyHint(secret string) string {
	if len(secret) <= 8 {
		return "••••"
	}
	return "••••" + secret[len(secret)-4:]
}
