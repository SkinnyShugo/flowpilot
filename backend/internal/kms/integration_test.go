package kms

import (
	"context"
	"crypto/ed25519"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Live provider tests (skipped unless configured):
//
//	FLOWPILOT_TEST_VAULT_ADDR, FLOWPILOT_TEST_VAULT_TOKEN_FILE  Vault dev server with
//	    transit enabled, keys fp-kek (aes256-gcm96) and fp-sign (ed25519)
//	FLOWPILOT_TEST_AWS_ENDPOINT  LocalStack (e.g. http://127.0.0.1:4566); dummy creds
func vaultClient(t *testing.T) *VaultClient {
	addr, tf := os.Getenv("FLOWPILOT_TEST_VAULT_ADDR"), os.Getenv("FLOWPILOT_TEST_VAULT_TOKEN_FILE")
	if addr == "" || tf == "" {
		t.Skip("FLOWPILOT_TEST_VAULT_ADDR / FLOWPILOT_TEST_VAULT_TOKEN_FILE not set")
	}
	c, err := NewVaultClient(addr, "transit", "", tf, true)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLiveVaultTransit(t *testing.T) {
	ctx := context.Background()
	c := vaultClient(t)
	k := &VaultKEK{C: c, Key: "fp-kek"}
	w, err := k.Wrap(ctx, make([]byte, 32), []byte("fp-dek:vault:fp-kek:x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Unwrap(ctx, w, []byte("fp-dek:vault:fp-kek:y")); err == nil {
		t.Fatal("Vault accepted wrong associated_data")
	}
	if err := k.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if pt, err := k.Unwrap(ctx, w, []byte("fp-dek:vault:fp-kek:x")); err != nil || len(pt) != 32 {
		t.Fatalf("old version no longer decrypts after rotation: %v", err)
	}
	s, err := NewVaultSigner(ctx, c, "fp-sign")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(ctx, []byte("hello"))
	if err != nil || !ed25519.Verify(s.Public(), []byte("hello"), sig) {
		t.Fatalf("vault ed25519 sign/verify: %v", err)
	}
	t.Logf("vault signer kid=%s", s.KeyID())
}

func TestLiveLocalStackKMS(t *testing.T) {
	ep := os.Getenv("FLOWPILOT_TEST_AWS_ENDPOINT")
	if ep == "" {
		t.Skip("FLOWPILOT_TEST_AWS_ENDPOINT not set")
	}
	ctx := context.Background()
	api := awskms.New(awskms.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep),
		Credentials: aws.AnonymousCredentials{}})
	sym, err := api.CreateKey(ctx, &awskms.CreateKeyInput{})
	if err != nil {
		t.Fatal(err)
	}
	k := &AWSKEK{API: api, KeyID: *sym.KeyMetadata.KeyId}
	w, err := k.Wrap(ctx, make([]byte, 32), []byte("aad-1"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := k.Unwrap(ctx, w, []byte("aad-1")); err != nil || len(pt) != 32 {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := k.Unwrap(ctx, w, []byte("aad-2")); err == nil {
		t.Fatal("KMS accepted the wrong encryption context")
	}
	ed, err := api.CreateKey(ctx, &awskms.CreateKeyInput{KeySpec: types.KeySpecEccNistEdwards25519, KeyUsage: types.KeyUsageTypeSignVerify})
	if err != nil {
		t.Skipf("LocalStack cannot create ECC_NIST_EDWARDS25519 keys: %v", err)
	}
	s, err := NewAWSSigner(ctx, api, *ed.KeyMetadata.KeyId, nil)
	if err != nil {
		t.Skipf("LocalStack Ed25519 GetPublicKey unsupported: %v", err)
	}
	if _, err := s.Sign(ctx, []byte("hello")); err != nil {
		t.Fatalf("ed25519 sign: %v", err)
	}
}
