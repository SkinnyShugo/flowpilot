package secrets

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// Shared cross-language test vector keys (NOT real secrets): bytes 0..31
// and 32..63, generated at runtime so no key-looking literal is committed.
var (
	testKey1 = seqKey(0)
	testKey2 = seqKey(32)
)

func seqKey(start byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestEnvelopeRoundTripAndAAD(t *testing.T) {
	kr, err := ParseKeyring("k1:"+testKey1, "k1")
	if err != nil {
		t.Fatal(err)
	}
	env, err := kr.Encrypt([]byte("sk-test-123"), "provider:abc")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(env, "sk-test") {
		t.Fatal("plaintext leaked into envelope")
	}
	pt, err := kr.Decrypt(env, "provider:abc")
	if err != nil || string(pt) != "sk-test-123" {
		t.Fatalf("decrypt = %q, %v", pt, err)
	}
	if _, err := kr.Decrypt(env, "provider:other"); err == nil {
		t.Fatal("AAD mismatch must fail")
	}
}

func TestEnvelopeRotation(t *testing.T) {
	old, _ := ParseKeyring("k1:"+testKey1, "k1")
	env, _ := old.Encrypt([]byte("secret"), "ctx")
	both, _ := ParseKeyring("k1:"+testKey1+",k2:"+testKey2, "k2")
	if pt, err := both.Decrypt(env, "ctx"); err != nil || string(pt) != "secret" {
		t.Fatal("new keyring must still read old envelopes")
	}
	re, err := both.Rewrap(env, "ctx")
	if err != nil {
		t.Fatal(err)
	}
	onlyNew, _ := ParseKeyring("k2:"+testKey2, "k2")
	if pt, err := onlyNew.Decrypt(re, "ctx"); err != nil || string(pt) != "secret" {
		t.Fatalf("rewrapped envelope: %v", err)
	}
}

// pythonVector was produced by ai-workers/flowpilot_workers/crypto.py with
// keyring k1=testKey1 and aad "provider:vector"; plaintext "hello-from-python".
// It proves both implementations share one envelope format.
var pythonVector = "fpenc:v1:eyJraWQiOiJrMSIsInduIjoiVzdHOG1wRFJNWUwraGpScSIsIndrIjoiL0ovS2pCZTJvbXJUdTN0bklhdHBNUjNPWFFDNXB2RldyTFdPVCtWdGtmUUN0SkF6UUZmbFRMaU5YODdFMWZidyIsIm4iOiJBQnNLUEQyLytDVzcxWEs0IiwiY3QiOiJqaEJjRG5ab3Ivc0U4cFcyelVPbjdDQldyc29JeTVGbjczaGN2SFU2NkMrTyJ9"

func TestPythonInterop(t *testing.T) {
	if pythonVector == "" {
		t.Skip("vector not generated")
	}
	kr, _ := ParseKeyring("k1:"+testKey1, "k1")
	pt, err := kr.Decrypt(pythonVector, "provider:vector")
	if err != nil || string(pt) != "hello-from-python" {
		t.Fatalf("python vector: %q %v", pt, err)
	}
}

func TestBadKeyring(t *testing.T) {
	if _, err := ParseKeyring("k1:"+base64.StdEncoding.EncodeToString([]byte("short")), "k1"); err == nil {
		t.Fatal("short key must fail")
	}
	if _, err := ParseKeyring("k1:"+testKey1, "missing"); err == nil {
		t.Fatal("missing active key must fail")
	}
}

func TestWorkflowSignature(t *testing.T) {
	s, err := NewWorkflowSigner("wk1", testKey1, nil)
	if err != nil {
		t.Fatal(err)
	}
	wf := &model.Workflow{ID: "wf", Definition: model.Definition{Nodes: []model.Node{{ID: "a", Type: "trigger", Config: map[string]any{"z": 1, "a": 2}}}}}
	if err := s.SignWorkflow(wf); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyWorkflow(wf); err != nil {
		t.Fatalf("verify: %v", err)
	}
	wf.Definition.Nodes[0].Uses = "evil.exec"
	if err := s.VerifyWorkflow(wf); !errors.Is(err, ErrBadSignature) {
		t.Fatal("tampered definition must fail")
	}
	wf.Definition.Nodes[0].Uses = ""
	wf.ID = "other"
	if err := s.VerifyWorkflow(wf); !errors.Is(err, ErrBadSignature) {
		t.Fatal("signature must be bound to workflow id")
	}
}

func TestJobAuth(t *testing.T) {
	ja, err := NewJobAuth([]byte(strings.Repeat("k", 32)), NewMemoryNonces())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m, _ := ja.Sign([]byte(`{"job":"1"}`))
	if _, err := ja.Verify(ctx, m); err != nil {
		t.Fatal(err)
	}
	if _, err := ja.Verify(ctx, m); !errors.Is(err, ErrJobReplay) {
		t.Fatalf("replay err = %v", err)
	}
	m2, _ := ja.Sign([]byte(`{"job":"2"}`))
	m2.Payload = `{"job":"evil"}`
	if _, err := ja.Verify(ctx, m2); !errors.Is(err, ErrJobSignature) {
		t.Fatalf("tamper err = %v", err)
	}
	ja.now = func() time.Time { return time.Now().Add(-time.Hour) }
	old, _ := ja.Sign([]byte(`{}`))
	ja.now = time.Now
	if _, err := ja.Verify(ctx, old); !errors.Is(err, ErrJobStale) {
		t.Fatalf("stale err = %v", err)
	}
	if _, err := NewJobAuth([]byte("short"), nil); err == nil {
		t.Fatal("short key must fail")
	}
}

// Python's jobauth.py produced this MAC for ts=1700000000 nonce=abcd payload={"x":1}.
func TestJobAuthPythonInterop(t *testing.T) {
	ja, _ := NewJobAuth([]byte(strings.Repeat("k", 32)), nil)
	if got := ja.mac("1700000000", "abcd", `{"x":1}`); got != "f920da1a9a922cd57350e2a2b749a2ded1bda8efcfff7ba0bd5e9958be0999b7" {
		t.Fatalf("mac mismatch with Python: %s", got)
	}
}

func TestEnvelopeTamperWrongKeyAndNonceUniqueness(t *testing.T) {
	kr, _ := ParseKeyring("k1:"+testKey1, "k1")
	other, _ := ParseKeyring("k1:"+testKey2, "k1")
	env, _ := kr.Encrypt([]byte("secret"), "ctx")
	if _, err := other.Decrypt(env, "ctx"); err == nil {
		t.Fatal("wrong master key must fail")
	}
	// Flip one byte of the ciphertext inside the envelope.
	e, _ := parse(env)
	ct, _ := base64.StdEncoding.DecodeString(e.Ciphertext)
	ct[0] ^= 0xFF
	e.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	raw, _ := json.Marshal(e)
	if _, err := kr.Decrypt(EnvelopePrefix+base64.RawURLEncoding.EncodeToString(raw), "ctx"); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	seen := map[string]bool{}
	for range 500 {
		env, _ := kr.Encrypt([]byte("same"), "ctx")
		e, _ := parse(env)
		if seen[e.Nonce] || seen["w"+e.WrapNonce] {
			t.Fatal("nonce reuse detected")
		}
		seen[e.Nonce], seen["w"+e.WrapNonce] = true, true
	}
	if _, err := kr.Decrypt("garbage", "ctx"); err == nil {
		t.Fatal("garbage must fail")
	}
}

// TestWorkerKeyVector pins the derivation shared with the Python worker
// (ai-workers/tests/test_worker_scope.py).
func TestWorkerKeyVector(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	want := "5340bdb4fc263341f230f973ade0d1f15731f43ff45f1bb1f489a77d80b2990d"
	if got := hex.EncodeToString(WorkerKey(master, "acme", "w1")); got != want {
		t.Fatalf("WorkerKey = %s", got)
	}
	if hex.EncodeToString(WorkerKey(master, "globex", "w1")) == want {
		t.Fatal("tenant must be part of the derivation")
	}
}
