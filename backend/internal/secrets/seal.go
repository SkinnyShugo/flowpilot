package secrets

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
)

// StateSealer HMAC-seals mutable state rows (runs, approvals) so that a
// database writer cannot silently mark a test as passed or an approval as
// approved (SB-P1). The key is derived from operator config (environment),
// never stored in the database.
type StateSealer struct{ key []byte }

// NewStateSealer derives a sealing key from master material with a fixed
// domain label, so it is independent from every other use of that material.
func NewStateSealer(material []byte) (*StateSealer, error) {
	if len(material) < 32 {
		return nil, errors.New("state seal: key material must be >= 32 bytes")
	}
	m := hmac.New(sha256.New, material)
	m.Write([]byte("flowpilot:state-seal:v1"))
	return &StateSealer{key: m.Sum(nil)}, nil
}

// Seal returns base64(HMAC-SHA256(key, kind || 0x00 || json(v))).
func (s *StateSealer) Seal(kind string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write(b)
	return base64.RawStdEncoding.EncodeToString(m.Sum(nil)), nil
}

// Verify checks a seal in constant time.
func (s *StateSealer) Verify(kind string, v any, seal string) bool {
	want, err := s.Seal(kind, v)
	return err == nil && seal != "" && hmac.Equal([]byte(want), []byte(seal))
}

func (s *StateSealer) String() string { return "StateSealer{key:[REDACTED]}" }
