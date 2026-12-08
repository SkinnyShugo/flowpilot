package secrets

import "log/slog"

// Key-holding types never print their material via fmt (%v, %+v, %#v),
// encoding/json or log/slog (module finding SA-08).

func (k *Keyring) String() string               { return "Keyring{active:" + k.active + ", keys:[REDACTED]}" }
func (k *Keyring) GoString() string             { return k.String() }
func (k *Keyring) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED keyring]"`), nil }
func (k *Keyring) LogValue() slog.Value         { return slog.StringValue(k.String()) }

func (s *WorkflowSigner) String() string {
	return "WorkflowSigner{keyId:" + s.KeyID() + ", private:[REDACTED]}"
}
func (s *WorkflowSigner) GoString() string             { return s.String() }
func (s *WorkflowSigner) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED signer]"`), nil }
func (s *WorkflowSigner) LogValue() slog.Value         { return slog.StringValue(s.String()) }

func (j *JobAuth) String() string               { return "JobAuth{key:[REDACTED]}" }
func (j *JobAuth) GoString() string             { return j.String() }
func (j *JobAuth) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }
func (j *JobAuth) LogValue() slog.Value         { return slog.StringValue(j.String()) }
