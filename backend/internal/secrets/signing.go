package secrets

import (
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/SkinnyShugo/flowpilot/backend/internal/kms"

	"github.com/SkinnyShugo/flowpilot/backend/internal/model"
)

// ErrBadSignature means a workflow definition failed verification.
var ErrBadSignature = errors.New("invalid or missing workflow signature")

// WorkflowSigner signs and verifies workflow definitions with Ed25519.
// The API signs on every create/update; the engine verifies before a run
// starts and before every resume, so a definition edited directly in the
// database (or injected via a compromised replica) will not execute.
type WorkflowSigner struct {
	s kms.Signer
}

// NewWorkflowSigner builds a local (development) signer from a base64
// 32-byte Ed25519 seed. Extra trusted public keys (keyID -> base64 pubkey)
// allow rotation. Generate a seed with: openssl rand -base64 32
func NewWorkflowSigner(keyID, seedB64 string, extraTrusted map[string]string) (*WorkflowSigner, error) {
	ls, err := kms.NewLocalSigner(keyID, seedB64, extraTrusted)
	if err != nil {
		return nil, fmt.Errorf("FLOWPILOT_SIGNING_KEY: %w", err)
	}
	return &WorkflowSigner{s: ls}, nil
}

// NewWorkflowSignerFrom uses any key provider (local, Vault Transit, AWS KMS).
func NewWorkflowSignerFrom(s kms.Signer) *WorkflowSigner { return &WorkflowSigner{s: s} }

// PublicKey returns the active base64 public key (safe to publish).
func (s *WorkflowSigner) PublicKey() string {
	return base64.StdEncoding.EncodeToString(s.s.Public())
}

// KeyID is the active signing key id.
func (s *WorkflowSigner) KeyID() string { return s.s.KeyID() }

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

// digestMessage is the v3 signing input: a short, domain-separated digest of
// the v2 message, so remote signers (AWS KMS: <= 4096 bytes) work for any
// definition size.
func digestMessage(v2 []byte) []byte {
	d := sha512.Sum512(v2)
	return []byte("flowpilot-workflow:v3:" + hex.EncodeToString(d[:]))
}

const sigV3 = "v3:"

// SignWorkflow sets wf.Signature ("v3:" + base64) and wf.SigningKeyID.
func (s *WorkflowSigner) SignWorkflow(wf *model.Workflow) error {
	msg, err := message(wf)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
	defer cancel()
	sig, err := s.s.Sign(ctx, digestMessage(msg))
	if err != nil {
		return fmt.Errorf("sign workflow: %w", err)
	}
	wf.Signature = sigV3 + base64.StdEncoding.EncodeToString(sig)
	wf.SigningKeyID = s.s.KeyID()
	return nil
}

// VerifyWorkflow implements engine.WorkflowVerifier. It accepts v3 (digest)
// signatures and legacy v2 signatures over the full message.
func (s *WorkflowSigner) VerifyWorkflow(wf *model.Workflow) error {
	pub, ok := s.s.Trusted()[wf.SigningKeyID]
	if !ok || wf.Signature == "" {
		return ErrBadSignature
	}
	raw, v3 := strings.CutPrefix(wf.Signature, sigV3)
	sig, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return ErrBadSignature
	}
	msg, err := message(wf)
	if err != nil {
		return err
	}
	if v3 {
		msg = digestMessage(msg)
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrBadSignature
	}
	return nil
}
