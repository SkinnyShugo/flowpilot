package kms

import "log/slog"

// Key-holding types never print their material via fmt, JSON or slog.

func (s *LocalSigner) String() string               { return "LocalSigner{kid:" + s.kid + ", seed:[REDACTED]}" }
func (s *LocalSigner) GoString() string             { return s.String() }
func (s *LocalSigner) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED signer]"`), nil }
func (s *LocalSigner) LogValue() slog.Value         { return slog.StringValue(s.String()) }

func (v *VaultClient) String() string {
	return "VaultClient{addr:" + v.Addr + ", mount:" + v.Mount + ", token:[REDACTED]}"
}
func (v *VaultClient) GoString() string             { return v.String() }
func (v *VaultClient) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED vault client]"`), nil }
func (v *VaultClient) LogValue() slog.Value         { return slog.StringValue(v.String()) }
