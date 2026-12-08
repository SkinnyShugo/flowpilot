package kms

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// VaultClient talks to the Vault Transit secrets engine over its HTTP API.
// The token is read per request (TokenFile allows rotation by an agent such
// as Vault Agent) and is never logged or included in errors.
type VaultClient struct {
	Addr      string // e.g. https://vault.internal:8200
	Mount     string // transit mount, default "transit"
	Token     string
	TokenFile string
	HTTP      *http.Client
}

// NewVaultClient validates the address (https required unless allowHTTP).
func NewVaultClient(addr, mount, token, tokenFile string, allowHTTP bool) (*VaultClient, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("VAULT_ADDR must be an absolute URL without credentials")
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return nil, errors.New("VAULT_ADDR must use https (http only for a local dev server outside production)")
	}
	if token == "" && tokenFile == "" {
		return nil, errors.New("VAULT_TOKEN or VAULT_TOKEN_FILE is required")
	}
	if mount == "" {
		mount = "transit"
	}
	return &VaultClient{Addr: strings.TrimRight(addr, "/"), Mount: strings.Trim(mount, "/"), Token: token, TokenFile: tokenFile,
		HTTP: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (v *VaultClient) token() (string, error) {
	if v.TokenFile != "" {
		b, err := os.ReadFile(v.TokenFile) // #nosec G304 -- operator-configured path
		if err != nil {
			return "", errors.New("cannot read VAULT_TOKEN_FILE")
		}
		return strings.TrimSpace(string(b)), nil
	}
	return v.Token, nil
}

// Do calls /v1/<mount>/<path>. Errors carry the path and status only.
func (v *VaultClient) Do(ctx context.Context, method, path string, body, out any) error {
	tok, err := v.token()
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.Addr+"/v1/"+v.Mount+"/"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("X-Vault-Token", tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("vault %s: request failed", path)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("vault %s: HTTP %d", path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("vault %s: bad response", path)
		}
	}
	return nil
}

// VaultKEK wraps DEKs with a Transit aes256-gcm96 key; aad is passed as
// Transit associated_data so a wrapped key cannot be moved to another row.
type VaultKEK struct {
	C   *VaultClient
	Key string
}

func (k *VaultKEK) ID() string { return Vault + ":" + k.Key }

func (k *VaultKEK) Wrap(ctx context.Context, dek, aad []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	err := k.C.Do(ctx, http.MethodPost, "encrypt/"+url.PathEscape(k.Key), map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(dek), "associated_data": base64.StdEncoding.EncodeToString(aad)}, &out)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(out.Data.Ciphertext, "vault:v") {
		return nil, errors.New("vault encrypt: unexpected ciphertext")
	}
	return []byte(out.Data.Ciphertext), nil
}

func (k *VaultKEK) Unwrap(ctx context.Context, wrapped, aad []byte) ([]byte, error) {
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	err := k.C.Do(ctx, http.MethodPost, "decrypt/"+url.PathEscape(k.Key), map[string]string{
		"ciphertext": string(wrapped), "associated_data": base64.StdEncoding.EncodeToString(aad)}, &out)
	if err != nil {
		return nil, errors.New("decryption failed")
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

// Rotate creates a new Transit key version (old versions keep decrypting).
func (k *VaultKEK) Rotate(ctx context.Context) error {
	return k.C.Do(ctx, http.MethodPost, "keys/"+url.PathEscape(k.Key)+"/rotate", map[string]string{}, nil)
}

// VaultSigner signs with a Transit ed25519 key. Public keys of every
// version are loaded at start-up; restart after rotating.
type VaultSigner struct {
	C      *VaultClient
	Key    string
	mu     sync.RWMutex
	latest int
	pubs   map[string]ed25519.PublicKey
}

// NewVaultSigner loads the key's versions (the key must be type ed25519).
func NewVaultSigner(ctx context.Context, c *VaultClient, key string) (*VaultSigner, error) {
	s := &VaultSigner{C: c, Key: key}
	return s, s.Refresh(ctx)
}

// Refresh reloads key versions (after `vault write -f transit/keys/K/rotate`).
func (s *VaultSigner) Refresh(ctx context.Context) error {
	var out struct {
		Data struct {
			Type          string                     `json:"type"`
			LatestVersion int                        `json:"latest_version"`
			Keys          map[string]json.RawMessage `json:"keys"`
		} `json:"data"`
	}
	if err := s.C.Do(ctx, http.MethodGet, "keys/"+url.PathEscape(s.Key), nil, &out); err != nil {
		return err
	}
	if out.Data.Type != "ed25519" {
		return fmt.Errorf("vault signing key %q must be type ed25519 (got %q)", s.Key, out.Data.Type)
	}
	pubs := map[string]ed25519.PublicKey{}
	for ver, raw := range out.Data.Keys {
		var k struct {
			PublicKey string `json:"public_key"`
		}
		if json.Unmarshal(raw, &k) != nil {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(b) != ed25519.PublicKeySize {
			continue
		}
		pubs[s.kidFor(ver)] = b
	}
	if _, ok := pubs[s.kidFor(strconv.Itoa(out.Data.LatestVersion))]; !ok {
		return errors.New("vault signing key: latest version has no public key")
	}
	s.mu.Lock()
	s.latest, s.pubs = out.Data.LatestVersion, pubs
	s.mu.Unlock()
	return nil
}

func (s *VaultSigner) kidFor(ver string) string { return Vault + ":" + s.Key + ":v" + ver }

func (s *VaultSigner) KeyID() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.kidFor(strconv.Itoa(s.latest))
}

func (s *VaultSigner) Public() ed25519.PublicKey { return s.Trusted()[s.KeyID()] }

func (s *VaultSigner) Trusted() map[string]ed25519.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]ed25519.PublicKey, len(s.pubs))
	for k, v := range s.pubs {
		out[k] = v
	}
	return out
}

func (s *VaultSigner) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	s.mu.RLock()
	ver := s.latest
	s.mu.RUnlock()
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	err := s.C.Do(ctx, http.MethodPost, "sign/"+url.PathEscape(s.Key), map[string]any{
		"input": base64.StdEncoding.EncodeToString(msg), "key_version": ver}, &out)
	if err != nil {
		return nil, err
	}
	prefix := "vault:v" + strconv.Itoa(ver) + ":"
	if !strings.HasPrefix(out.Data.Signature, prefix) {
		return nil, errors.New("vault sign: unexpected key version in signature")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(out.Data.Signature, prefix))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("vault sign: malformed signature")
	}
	return sig, nil
}
