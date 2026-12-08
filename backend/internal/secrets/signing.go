package secrets

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// ErrBadSignature means a workflow definition failed verification.
var ErrBadSignature = errors.New("invalid or missing workflow signature")

// WorkflowSigner signs and verifies workflow definitions with Ed25519.
// The API signs on every create/update; the engine verifies before a run
// starts and before every resume, so a definition edited directly in the
// database (or injected via a compromised replica) will not execute.
type WorkflowSigner struct {
	keyID   string
	private ed25519.PrivateKey
	trusted map[string]ed25519.PublicKey // keyID -> public key (rotation)
}

// NewWorkflowSigner builds a signer from a base64 32-byte Ed25519 seed.
// Extra trusted public keys (keyID -> base64 pubkey) allow rotation.
// Generate a seed with: openssl rand -base64 32
func NewWorkflowSigner(keyID, seedB64 string, extraTrusted map[string]string) (*WorkflowSigner, error) {
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("FLOWPILOT_SIGNING_KEY must be a base64 %d-byte Ed25519 seed", ed25519.SeedSize)
	}
	if keyID == "" {
		keyID = "default"
	}
	priv := ed25519.NewKeyFromSeed(seed)
	s := &WorkflowSigner{keyID: keyID, private: priv, trusted: map[string]ed25519.PublicKey{keyID: priv.Public().(ed25519.PublicKey)}}
	for kid, pub := range extraTrusted {
		b, err := base64.StdEncoding.DecodeString(pub)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("trusted key %q is not a base64 Ed25519 public key", kid)
		}
		s.trusted[kid] = b
	}
	return s, nil
}

// PublicKey returns the active base64 public key (safe to publish).
func (s *WorkflowSigner) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.private.Public().(ed25519.PublicKey))
}

// Canonical returns the bytes that are signed. encoding/json emits struct
// fields in declaration order and map keys sorted, so this is stable.
func Canonical(def model.Definition) ([]byte, error) {
	return json.Marshal(def)
}

func message(wf *model.Workflow) ([]byte, error) {
	c, err := Canonical(wf.Definition)
	if err != nil {
		return nil, err
	}
	// v2 binds the workflow ID (definitions can't be swapped) AND the
	// publication (publisher + frozen delegable permissions + expiry), so a
	// database writer cannot re-attribute a workflow to a more privileged user.
	pub, err := json.Marshal(wf.Publication)
	if err != nil {
		return nil, err
	}
	msg := []byte("flowpilot-workflow:v2:" + wf.ID + ":")
	msg = append(msg, pub...)
	msg = append(msg, ':')
	return append(msg, c...), nil
}

// SignWorkflow sets wf.Signature and wf.SigningKeyID.
func (s *WorkflowSigner) SignWorkflow(wf *model.Workflow) error {
	msg, err := message(wf)
	if err != nil {
		return err
	}
	wf.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(s.private, msg))
	wf.SigningKeyID = s.keyID
	return nil
}

// VerifyWorkflow implements engine.WorkflowVerifier.
func (s *WorkflowSigner) VerifyWorkflow(wf *model.Workflow) error {
	pub, ok := s.trusted[wf.SigningKeyID]
	if !ok || wf.Signature == "" {
		return ErrBadSignature
	}
	sig, err := base64.StdEncoding.DecodeString(wf.Signature)
	if err != nil {
		return ErrBadSignature
	}
	msg, err := message(wf)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSignature
	}
	return nil
}
