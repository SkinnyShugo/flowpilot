package kms

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
)

// LocalSigner signs with an Ed25519 seed from the environment (development).
type LocalSigner struct {
	kid     string
	priv    ed25519.PrivateKey
	trusted map[string]ed25519.PublicKey
}

// NewLocalSigner builds a signer from a base64 32-byte seed. extra holds
// additional trusted public keys (kid -> base64) for rotation.
func NewLocalSigner(kid, seedB64 string, extra map[string]string) (*LocalSigner, error) {
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key must be a base64 %d-byte Ed25519 seed", ed25519.SeedSize)
	}
	if kid == "" {
		kid = "default"
	}
	priv := ed25519.NewKeyFromSeed(seed)
	s := &LocalSigner{kid: kid, priv: priv, trusted: map[string]ed25519.PublicKey{kid: priv.Public().(ed25519.PublicKey)}}
	for k, pub := range extra {
		b, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted key %q is not a base64 Ed25519 public key", k)
		}
		s.trusted[k] = b
	}
	return s, nil
}

func (s *LocalSigner) KeyID() string                         { return s.kid }
func (s *LocalSigner) Public() ed25519.PublicKey             { return s.priv.Public().(ed25519.PublicKey) }
func (s *LocalSigner) Trusted() map[string]ed25519.PublicKey { return s.trusted }
func (s *LocalSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, msg), nil
}
