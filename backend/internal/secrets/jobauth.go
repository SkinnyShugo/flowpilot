package secrets

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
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
	// identities). Empty for API-signed jobs and legacy shared-key results.
	KeyID string `json:"kid,omitempty"`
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
