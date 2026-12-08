package kms

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
)

// Settings selects providers (filled from FLOWPILOT_* variables by config).
type Settings struct {
	Production bool

	KEKProvider string // local | vault | awskms
	KEKKey      string // vault key name / AWS key id, ARN or alias

	SigningProvider string // local | vault | awskms
	SigningKeyRef   string // vault key name / AWS key id (remote)
	LocalSigningKey string // base64 Ed25519 seed (local)
	LocalSigningKID string
	// TrustedSigningKeys: extra kid -> base64 public key accepted for
	// verification (e.g. the old local key during a migration to KMS).
	TrustedSigningKeys map[string]string

	VaultAddr, VaultMount, VaultToken, VaultTokenFile string
}

// FromEnv reads the provider settings (secrets via *_FILE are supported for
// the Vault token only; AWS uses the SDK's default credential chain).
func FromEnv(production bool) Settings {
	s := Settings{Production: production,
		KEKProvider: envOr("FLOWPILOT_KMS_PROVIDER", Local), KEKKey: os.Getenv("FLOWPILOT_KMS_KEY"),
		SigningProvider: envOr("FLOWPILOT_SIGNING_PROVIDER", Local), SigningKeyRef: os.Getenv("FLOWPILOT_SIGNING_KEY_REF"),
		LocalSigningKID: envOr("FLOWPILOT_SIGNING_KEY_ID", "wk1"),
		VaultAddr:       os.Getenv("VAULT_ADDR"), VaultMount: envOr("FLOWPILOT_VAULT_TRANSIT_MOUNT", "transit"),
		VaultToken: os.Getenv("VAULT_TOKEN"), VaultTokenFile: os.Getenv("VAULT_TOKEN_FILE"),
		TrustedSigningKeys: map[string]string{}}
	for _, part := range strings.Split(os.Getenv("FLOWPILOT_TRUSTED_SIGNING_KEYS"), ",") {
		if kid, pub, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
			s.TrustedSigningKeys[kid] = pub
		}
	}
	return s
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// Built is the result of Build.
type Built struct {
	KEK    KEK // nil => local keyring keys only
	Signer Signer
	Vault  *VaultClient
	Status Status
}

// Build constructs the providers and enforces FailClosed.
func Build(ctx context.Context, s Settings) (*Built, error) {
	if err := FailClosed(s.Production, s.KEKProvider, s.SigningProvider); err != nil {
		return nil, err
	}
	b := &Built{Status: Status{KEKProvider: s.KEKProvider, SigningProvider: s.SigningProvider}}
	needVault := s.KEKProvider == Vault || s.SigningProvider == Vault
	if needVault {
		vc, err := NewVaultClient(s.VaultAddr, s.VaultMount, s.VaultToken, s.VaultTokenFile, !s.Production)
		if err != nil {
			return nil, err
		}
		b.Vault = vc
	}
	var aws AWSAPI
	if s.KEKProvider == AWSKMS || s.SigningProvider == AWSKMS {
		cfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("aws config: %w", err)
		}
		aws = awskms.NewFromConfig(cfg) // honours AWS_ENDPOINT_URL (e.g. LocalStack in tests)
	}
	switch s.KEKProvider {
	case Local:
	case Vault:
		if s.KEKKey == "" {
			return nil, fmt.Errorf("FLOWPILOT_KMS_KEY (Vault Transit key name) is required")
		}
		b.KEK = &VaultKEK{C: b.Vault, Key: s.KEKKey}
	case AWSKMS:
		if s.KEKKey == "" {
			return nil, fmt.Errorf("FLOWPILOT_KMS_KEY (AWS KMS key id/ARN/alias) is required")
		}
		b.KEK = &AWSKEK{API: aws, KeyID: s.KEKKey}
	default:
		return nil, fmt.Errorf("unknown FLOWPILOT_KMS_PROVIDER %q", s.KEKProvider)
	}
	extra := map[string]ed25519.PublicKey{}
	for kid, pub := range s.TrustedSigningKeys {
		raw, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("FLOWPILOT_TRUSTED_SIGNING_KEYS: %q is not a base64 Ed25519 public key", kid)
		}
		extra[kid] = raw
	}
	switch s.SigningProvider {
	case Local:
		ls, err := NewLocalSigner(s.LocalSigningKID, s.LocalSigningKey, s.TrustedSigningKeys)
		if err != nil {
			return nil, fmt.Errorf("FLOWPILOT_SIGNING_KEY: %w", err)
		}
		b.Signer = ls
	case Vault:
		vs, err := NewVaultSigner(ctx, b.Vault, s.SigningKeyRef)
		if err != nil {
			return nil, err
		}
		b.Signer = withExtra{vs, extra}
	case AWSKMS:
		as, err := NewAWSSigner(ctx, aws, s.SigningKeyRef, extra)
		if err != nil {
			return nil, err
		}
		b.Signer = as
	default:
		return nil, fmt.Errorf("unknown FLOWPILOT_SIGNING_PROVIDER %q", s.SigningProvider)
	}
	b.Status.SigningKeyID = b.Signer.KeyID()
	for kid := range b.Signer.Trusted() {
		b.Status.SigningKeyIDs = append(b.Status.SigningKeyIDs, kid)
	}
	b.Status.Dev = s.KEKProvider == Local || s.SigningProvider == Local
	if b.Status.Dev {
		b.Status.Warnings = append(b.Status.Warnings, DevWarning)
	}
	return b, nil
}

// withExtra adds operator-trusted public keys to a signer's Trusted set.
type withExtra struct {
	Signer
	extra map[string]ed25519.PublicKey
}

func (w withExtra) Trusted() map[string]ed25519.PublicKey {
	out := w.Signer.Trusted()
	for k, v := range w.extra {
		out[k] = v
	}
	return out
}
