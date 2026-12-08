// Package kms abstracts where FlowPilot's root keys live.
//
// Two capabilities are pluggable:
//
//   - KEK: wraps/unwraps the per-secret data keys (DEKs) of the envelope
//     format in package secrets. The DEK never leaves the process; only the
//     wrapping happens in the key service.
//   - Signer: Ed25519 signatures for workflow definitions and worker jobs.
//
// Providers: "local" (keys in environment variables; development only),
// "vault" (HashiCorp Vault Transit) and "awskms" (AWS KMS). Production
// refuses "local" (FailClosed). Key IDs written into envelopes are
// namespaced ("k1", "vault:<key>", "awskms:<key-id>") so old envelopes stay
// readable after a provider migration until `fpctl rewrap` has run.
package kms

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
)

// KEK wraps data-encryption keys. aad binds the wrapped key to its use.
type KEK interface {
	ID() string
	Wrap(ctx context.Context, dek, aad []byte) ([]byte, error)
	Unwrap(ctx context.Context, wrapped, aad []byte) ([]byte, error)
}

// Signer produces Ed25519 signatures. Trusted returns every public key that
// verification should accept (all key versions, so rotation does not
// invalidate existing signatures).
type Signer interface {
	KeyID() string
	Public() ed25519.PublicKey
	Trusted() map[string]ed25519.PublicKey
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

// Provider names.
const (
	Local  = "local"
	Vault  = "vault"
	AWSKMS = "awskms"
)

// ErrDevProvider is returned when production is configured with a dev provider.
var ErrDevProvider = errors.New("kms: the local key provider is for development only and is refused in production")

// Status describes the configured providers for the admin UI. It never
// contains key material.
type Status struct {
	KEKProvider     string   `json:"kekProvider"`
	ActiveKEK       string   `json:"activeKek"`
	ReadableKEKs    []string `json:"readableKeks"`
	SigningProvider string   `json:"signingProvider"`
	SigningKeyID    string   `json:"signingKeyId"`
	SigningKeyIDs   []string `json:"signingKeyIds"`
	Dev             bool     `json:"dev"`
	Warnings        []string `json:"warnings,omitempty"`
}

// FailClosed enforces the production rule: no dev providers.
func FailClosed(production bool, kekProvider, signingProvider string) error {
	if !production {
		return nil
	}
	var errs []error
	for name, p := range map[string]string{"FLOWPILOT_KMS_PROVIDER": kekProvider, "FLOWPILOT_SIGNING_PROVIDER": signingProvider} {
		switch p {
		case Vault, AWSKMS:
		case Local, "":
			errs = append(errs, fmt.Errorf("%s=%q: %w", name, p, ErrDevProvider))
		default:
			errs = append(errs, fmt.Errorf("%s=%q: unknown provider", name, p))
		}
	}
	return errors.Join(errs...)
}

// DevWarning is logged loudly whenever a local provider is in use.
const DevWarning = "!!! LOCAL KEY PROVIDER IN USE: root keys are plain environment variables. Development only — production refuses this; configure FLOWPILOT_KMS_PROVIDER/FLOWPILOT_SIGNING_PROVIDER=vault|awskms !!!"

// ParseRef splits "vault:name" / "awskms:id" key IDs.
func ParseRef(kid string) (provider, ref string) {
	if p, r, ok := strings.Cut(kid, ":"); ok && (p == Vault || p == AWSKMS) {
		return p, r
	}
	return Local, kid
}
