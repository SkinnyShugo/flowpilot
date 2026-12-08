package kms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// fakeAWS is an in-memory KMS: AES-GCM KEK bound to the encryption context
// (like the real service) and one Ed25519 signing key.
type fakeAWS struct {
	kek  cipher.AEAD
	priv ed25519.PrivateKey
	spec types.KeySpec
}

func newFakeAWS(t *testing.T) *fakeAWS {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &fakeAWS{kek: g, priv: priv, spec: types.KeySpecEccNistEdwards25519}
}

func ctxAAD(c map[string]string) []byte { return []byte(fmt.Sprint(c)) }

func (f *fakeAWS) Encrypt(_ context.Context, in *awskms.EncryptInput, _ ...func(*awskms.Options)) (*awskms.EncryptOutput, error) {
	n := make([]byte, 12)
	_, _ = rand.Read(n)
	return &awskms.EncryptOutput{CiphertextBlob: append(n, f.kek.Seal(nil, n, in.Plaintext, ctxAAD(in.EncryptionContext))...)}, nil
}

func (f *fakeAWS) Decrypt(_ context.Context, in *awskms.DecryptInput, _ ...func(*awskms.Options)) (*awskms.DecryptOutput, error) {
	pt, err := f.kek.Open(nil, in.CiphertextBlob[:12], in.CiphertextBlob[12:], ctxAAD(in.EncryptionContext))
	if err != nil {
		return nil, errors.New("InvalidCiphertextException")
	}
	return &awskms.DecryptOutput{Plaintext: pt}, nil
}

func (f *fakeAWS) Sign(_ context.Context, in *awskms.SignInput, _ ...func(*awskms.Options)) (*awskms.SignOutput, error) {
	if in.SigningAlgorithm != types.SigningAlgorithmSpecEd25519Sha512 || in.MessageType != types.MessageTypeRaw {
		return nil, errors.New("unsupported")
	}
	return &awskms.SignOutput{Signature: ed25519.Sign(f.priv, in.Message)}, nil
}

func (f *fakeAWS) GetPublicKey(_ context.Context, _ *awskms.GetPublicKeyInput, _ ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error) {
	der, _ := x509.MarshalPKIXPublicKey(f.priv.Public())
	return &awskms.GetPublicKeyOutput{PublicKey: der, KeySpec: f.spec, KeyId: aws.String("arn:aws:kms:test:key/1")}, nil
}

func TestSecKMSFailClosedInProduction(t *testing.T) {
	if err := FailClosed(true, Local, Vault); !errors.Is(err, ErrDevProvider) {
		t.Fatalf("local KEK accepted in production: %v", err)
	}
	if err := FailClosed(true, Vault, ""); !errors.Is(err, ErrDevProvider) {
		t.Fatalf("empty signing provider accepted in production: %v", err)
	}
	if err := FailClosed(true, Vault, AWSKMS); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(context.Background(), Settings{Production: true, KEKProvider: Local, SigningProvider: Local}); err == nil {
		t.Fatal("Build allowed dev providers in production")
	}
	if _, err := NewVaultClient("http://vault:8200", "transit", "tok", "", false); err == nil {
		t.Fatal("plain-http Vault accepted outside development")
	}
	if _, err := NewVaultClient("https://user:pw@vault:8200", "transit", "tok", "", false); err == nil {
		t.Fatal("credentials in VAULT_ADDR accepted")
	}
}

func TestAWSKEKAndSigner(t *testing.T) {
	ctx := context.Background()
	f := newFakeAWS(t)
	k := &AWSKEK{API: f, KeyID: "alias/fp"}
	w, err := k.Wrap(ctx, []byte("dek"), []byte("fp-dek:a"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := k.Unwrap(ctx, w, []byte("fp-dek:a")); err != nil || string(pt) != "dek" {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := k.Unwrap(ctx, w, []byte("fp-dek:b")); err == nil {
		t.Fatal("wrong AAD (encryption context) accepted")
	}
	s, err := NewAWSSigner(ctx, f, "alias/sign", nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(ctx, []byte("m"))
	if err != nil || !ed25519.Verify(s.Public(), []byte("m"), sig) {
		t.Fatalf("aws sign: %v", err)
	}
	if _, err := s.Sign(ctx, bytes.Repeat([]byte("x"), 4097)); err == nil {
		t.Fatal("message above the 4096-byte KMS limit accepted")
	}
	f.spec = types.KeySpecEccNistP256
	if _, err := NewAWSSigner(ctx, f, "alias/sign", nil); err == nil {
		t.Fatal("non-Ed25519 KMS key accepted")
	}
}

func TestSecVaultClientNoRedirectNoLeak(t *testing.T) {
	const token = "s.not-a-real-token-value"
	var seen string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("X-Vault-Token")
		if strings.Contains(r.URL.Path, "encrypt") {
			http.Redirect(w, r, "http://attacker.invalid/", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"errors":["permission denied ` + token + `"]}`))
	}))
	defer ts.Close()
	c, err := NewVaultClient(ts.URL, "transit", token, "", true)
	if err != nil {
		t.Fatal(err)
	}
	k := &VaultKEK{C: c, Key: "fp"}
	if _, err := k.Wrap(context.Background(), []byte("d"), []byte("a")); err == nil {
		t.Fatal("redirect followed")
	}
	_, err = NewVaultSigner(context.Background(), c, "fp")
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("error leaks token or body: %v", err)
	}
	if seen != token {
		t.Fatal("token not sent as header")
	}
	if s := fmt.Sprintf("%v %+v %#v", c, c, c); strings.Contains(s, token) {
		t.Fatalf("VaultClient formatting leaks the token: %s", s)
	}
	_ = base64.StdEncoding
}
