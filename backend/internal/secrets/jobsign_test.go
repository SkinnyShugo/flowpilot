package secrets

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
)

func testJobSigner(t *testing.T) (*JobSigner, *JobVerifier) {
	t.Helper()
	ls, err := kms.NewLocalSigner("jk1", base64.StdEncoding.EncodeToString(make([]byte, 32)), nil)
	if err != nil {
		t.Fatal(err)
	}
	js, err := NewJobSigner(ls, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return js, &JobVerifier{Trusted: ls.Trusted(), Nonces: NewMemoryNonces()}
}

func TestSecEd25519JobSigning(t *testing.T) {
	ctx := context.Background()
	js, v := testJobSigner(t)
	m, err := js.Sign(ctx, []byte(`{"id":"j1"}`))
	if err != nil || m.Alg != AlgEd25519 || m.KeyID != "jk1" || m.Exp == "" {
		t.Fatalf("sign: %+v %v", m, err)
	}
	if p, err := v.Verify(ctx, m); err != nil || string(p) != `{"id":"j1"}` {
		t.Fatalf("verify: %v", err)
	}
	if _, err := v.Verify(ctx, m); !errors.Is(err, ErrJobReplay) {
		t.Fatalf("replay accepted: %v", err)
	}
	fresh := func() SignedMessage { m, _ := js.Sign(ctx, []byte(`{"id":"j2"}`)); return m }
	cases := map[string]func(SignedMessage) SignedMessage{
		"payload tampered": func(m SignedMessage) SignedMessage { m.Payload = `{"id":"evil"}`; return m },
		"exp extended":     func(m SignedMessage) SignedMessage { m.Exp = "99999999999"; return m },
		"kid swapped":      func(m SignedMessage) SignedMessage { m.KeyID = "other"; return m },
		"downgrade to v1":  func(m SignedMessage) SignedMessage { m.Alg = ""; return m },
		"bad signature": func(m SignedMessage) SignedMessage {
			m.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
			return m
		},
	}
	for name, mut := range cases {
		if _, err := v.Verify(ctx, mut(fresh())); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A worker holding only the public key cannot mint a job: an HMAC v1
	// message signed with the old shared key is refused.
	ja, _ := NewJobAuth(make([]byte, 32), nil)
	old, _ := ja.Sign([]byte(`{"id":"j3"}`))
	if _, err := v.Verify(ctx, old); !errors.Is(err, ErrJobSignature) {
		t.Fatalf("v1 HMAC job accepted by an Ed25519 verifier: %v", err)
	}
}

func TestSecEd25519JobExpiryAndClock(t *testing.T) {
	ctx := context.Background()
	js, v := testJobSigner(t)
	base := time.Unix(1_800_000_000, 0)
	js.now = func() time.Time { return base }
	m, _ := js.Sign(ctx, []byte("p"))
	v.Now = func() time.Time { return base.Add(6 * time.Minute) }
	if _, err := v.Verify(ctx, m); !errors.Is(err, ErrJobExpired) {
		t.Fatalf("expired job accepted: %v", err)
	}
	v.Now = func() time.Time { return base.Add(-10 * time.Minute) }
	if _, err := v.Verify(ctx, m); !errors.Is(err, ErrJobStale) {
		t.Fatalf("job from the future accepted: %v", err)
	}
	if _, err := NewJobSigner(js.s, time.Hour); err == nil {
		t.Fatal("TTL above MaxJobTTL accepted")
	}
}

// TestJobV2Vector pins the wire format shared with the Python worker
// (tests/test_job_ed25519.py uses the same values).
func TestJobV2Vector(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	in := jobV2Input("1800000000", "1800000600", "00112233445566778899aabbccddeeff", "jk1", `{"id":"j1"}`)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, in))
	pub := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	b, _ := json.Marshal(map[string]string{"pub": pub, "sig": sig})
	const want = `{"pub":"A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=","sig":"alKiQERwCRnDTsthRKM5/gu4WZ/pWtS4aBFDQ4ao4pWrAv9ZXmP7GPnZ/NMAx2JPKpNH8M9gN5ywMsXICn48Bg=="}`
	if string(b) != want {
		t.Fatalf("vector changed: %s", b)
	}
}
