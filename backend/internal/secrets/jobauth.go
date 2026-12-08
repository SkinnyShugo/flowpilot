package secrets

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"
)

// Job message authentication (API <-> worker), HMAC-SHA256.
//
//	signature = hex(HMAC-SHA256(key, "fp-job:v1\n" + ts + "\n" + nonce + "\n" + payload))
//
// ts is unix seconds, nonce is 16 random bytes hex. A receiver rejects a
// message whose ts is outside MaxSkew, or whose nonce was already seen
// (NonceStore, e.g. Redis SET NX with TTL = 2*MaxSkew). The same scheme is
// implemented in ai-workers/flowpilot_workers/jobauth.py.

// MaxSkew is the accepted clock difference between signer and verifier.
const MaxSkew = 5 * time.Minute

var (
	ErrJobSignature = errors.New("job message: bad signature")
	ErrJobStale     = errors.New("job message: timestamp outside allowed window")
	ErrJobReplay    = errors.New("job message: nonce replayed")
)

// SignedMessage is the authenticated envelope placed on the queue.
type SignedMessage struct {
	Payload   string `json:"payload"`
	Timestamp string `json:"ts"`
	Nonce     string `json:"nonce"`
	Signature string `json:"sig"`
	// KeyID names the per-worker key that signed a RESULT (scoped worker
	// identities), or the Ed25519 key that signed a v2 JOB.
	KeyID string `json:"kid,omitempty"`
	// Alg is "ed25519" for v2 jobs (empty = v1 HMAC).
	Alg string `json:"alg,omitempty"`
	// Exp is the unix-seconds expiry of a v2 job.
	Exp string `json:"exp,omitempty"`
}

// NonceStore remembers nonces for replay protection.
type NonceStore interface {
	// Remember returns false if the nonce was already seen.
	Remember(ctx context.Context, nonce string, ttl time.Duration) (bool, error)
	// Forget removes a nonce (used when the work it guarded failed, so a
	// legitimate retry is not dropped as a replay).
	Forget(ctx context.Context, nonce string) error
}

// JobAuth signs and verifies job messages.
type JobAuth struct {
	key    []byte
	nonces NonceStore
	now    func() time.Time
}

// NewJobAuth requires a key of at least 32 bytes.
func NewJobAuth(key []byte, nonces NonceStore) (*JobAuth, error) {
	if len(key) < 32 {
		return nil, errors.New("FLOWPILOT_JOB_HMAC_KEY must be at least 32 bytes")
	}
	return &JobAuth{key: key, nonces: nonces, now: time.Now}, nil
}

func (j *JobAuth) mac(ts, nonce, payload string) string { return macWith(j.key, ts, nonce, payload) }

func macWith(key []byte, ts, nonce, payload string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "fp-job:v1\n%s\n%s\n%s", ts, nonce, payload)
	return hex.EncodeToString(m.Sum(nil))
}

// Sign wraps a payload.
func (j *JobAuth) Sign(payload []byte) (SignedMessage, error) {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return SignedMessage{}, err
	}
	ts := strconv.FormatInt(j.now().Unix(), 10)
	nonce := hex.EncodeToString(nb)
	return SignedMessage{Payload: string(payload), Timestamp: ts, Nonce: nonce, Signature: j.mac(ts, nonce, string(payload))}, nil
}

// Verify checks signature (constant time), freshness, then replay.
func (j *JobAuth) Verify(ctx context.Context, m SignedMessage) ([]byte, error) {
	return j.VerifyWith(ctx, m, j.key)
}

// VerifyWith is Verify with an explicit key (a worker's scoped key).
func (j *JobAuth) VerifyWith(ctx context.Context, m SignedMessage, key []byte) ([]byte, error) {
	want := macWith(key, m.Timestamp, m.Nonce, m.Payload)
	if !hmac.Equal([]byte(want), []byte(m.Signature)) {
		return nil, ErrJobSignature
	}
	ts, err := strconv.ParseInt(m.Timestamp, 10, 64)
	if err != nil {
		return nil, ErrJobStale
	}
	d := j.now().Sub(time.Unix(ts, 0))
	if d > MaxSkew || d < -MaxSkew {
		return nil, ErrJobStale
	}
	if j.nonces != nil {
		fresh, err := j.nonces.Remember(ctx, m.Nonce, 2*MaxSkew)
		if err != nil {
			return nil, err
		}
		if !fresh {
			return nil, ErrJobReplay
		}
	}
	return []byte(m.Payload), nil
}

// MemoryNonces is an in-process NonceStore (tests / single instance).
type MemoryNonces struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewMemoryNonces returns an empty store.
func NewMemoryNonces() *MemoryNonces { return &MemoryNonces{seen: map[string]time.Time{}} }

// Forget implements NonceStore.
func (m *MemoryNonces) Forget(_ context.Context, nonce string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.seen, nonce)
	return nil
}

// Remember implements NonceStore.
func (m *MemoryNonces) Remember(_ context.Context, nonce string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for k, exp := range m.seen {
		if now.After(exp) {
			delete(m.seen, k)
		}
	}
	if _, ok := m.seen[nonce]; ok {
		return false, nil
	}
	m.seen[nonce] = now.Add(ttl)
	return true, nil
}

// WorkerKey derives the result-signing key of one scoped worker identity.
// The API holds only the master job key; each worker is given ONLY its own
// derived key (fpctl worker-key), so a worker cannot sign results as another
// worker or for another tenant.
func WorkerKey(master []byte, tenant, workerID string) []byte {
	m := hmac.New(sha256.New, master)
	fmt.Fprintf(m, "flowpilot:worker-key:v1\n%s\n%s", tenant, workerID)
	return m.Sum(nil)
}

// ---- v2: Ed25519-signed jobs (API -> worker) ----
//
//	input = "fp-job:v2\n" + ts + "\n" + exp + "\n" + nonce + "\n" + kid + "\n" + hex(SHA-256(payload))
//	sig   = base64(Ed25519(input))
//
// Workers hold only PUBLIC keys (FLOWPILOT_JOB_VERIFY_KEYS), so a compromised
// worker can no longer forge jobs (FP-P4). The private key lives in the
// configured key provider (local seed, Vault Transit or AWS KMS).
// Implemented for workers in ai-workers/flowpilot_workers/jobauth.py.

// MaxJobTTL bounds exp - ts for v2 jobs.
const MaxJobTTL = 15 * time.Minute

// AlgEd25519 marks v2 job messages.
const AlgEd25519 = "ed25519"

// ErrJobExpired is returned for a v2 job past its expiry.
var ErrJobExpired = errors.New("job message: expired")

func jobV2Input(ts, exp, nonce, kid, payload string) []byte {
	d := sha256.Sum256([]byte(payload))
	return []byte("fp-job:v2\n" + ts + "\n" + exp + "\n" + nonce + "\n" + kid + "\n" + hex.EncodeToString(d[:]))
}

// JobSigner signs jobs with an Ed25519 key from a key provider.
type JobSigner struct {
	s   kms.Signer
	ttl time.Duration
	now func() time.Time
}

// NewJobSigner signs jobs valid for ttl (default 10 minutes, max MaxJobTTL).
func NewJobSigner(s kms.Signer, ttl time.Duration) (*JobSigner, error) {
	if s == nil {
		return nil, errors.New("job signer: no signing key provider")
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	if ttl > MaxJobTTL {
		return nil, fmt.Errorf("job TTL must be <= %s", MaxJobTTL)
	}
	return &JobSigner{s: s, ttl: ttl, now: time.Now}, nil
}

// KeyID is the signing key id workers must trust.
func (j *JobSigner) KeyID() string { return j.s.KeyID() }

// Sign wraps a job payload in a v2 signed message.
func (j *JobSigner) Sign(ctx context.Context, payload []byte) (SignedMessage, error) {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return SignedMessage{}, err
	}
	now := j.now()
	ts, exp := strconv.FormatInt(now.Unix(), 10), strconv.FormatInt(now.Add(j.ttl).Unix(), 10)
	nonce, kid := hex.EncodeToString(nb), j.s.KeyID()
	sig, err := j.s.Sign(ctx, jobV2Input(ts, exp, nonce, kid, string(payload)))
	if err != nil {
		return SignedMessage{}, fmt.Errorf("sign job: %w", err)
	}
	return SignedMessage{Payload: string(payload), Timestamp: ts, Nonce: nonce, KeyID: kid, Alg: AlgEd25519, Exp: exp,
		Signature: base64.StdEncoding.EncodeToString(sig)}, nil
}

// JobVerifier checks v2 jobs (used by tests and any Go consumer; the
// Python worker implements the same checks).
type JobVerifier struct {
	Trusted map[string]ed25519.PublicKey
	Nonces  NonceStore
	Now     func() time.Time
}

// Verify: algorithm, trusted key, signature, freshness, expiry, then replay.
func (v *JobVerifier) Verify(ctx context.Context, m SignedMessage) ([]byte, error) {
	if m.Alg != AlgEd25519 {
		return nil, ErrJobSignature // no downgrade to v1 HMAC
	}
	pub, ok := v.Trusted[m.KeyID]
	if !ok {
		return nil, ErrJobSignature
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || !ed25519.Verify(pub, jobV2Input(m.Timestamp, m.Exp, m.Nonce, m.KeyID, m.Payload), sig) {
		return nil, ErrJobSignature
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	ts, err1 := strconv.ParseInt(m.Timestamp, 10, 64)
	exp, err2 := strconv.ParseInt(m.Exp, 10, 64)
	if err1 != nil || err2 != nil || exp <= ts || time.Duration(exp-ts)*time.Second > MaxJobTTL {
		return nil, ErrJobStale
	}
	if d := time.Unix(ts, 0).Sub(now); d > MaxSkew {
		return nil, ErrJobStale // from the future
	}
	if now.Unix() >= exp {
		return nil, ErrJobExpired
	}
	if v.Nonces != nil {
		fresh, err := v.Nonces.Remember(ctx, "job:"+m.Nonce, time.Until(time.Unix(exp, 0))+MaxSkew)
		if err != nil {
			return nil, err
		}
		if !fresh {
			return nil, ErrJobReplay
		}
	}
	return []byte(m.Payload), nil
}
