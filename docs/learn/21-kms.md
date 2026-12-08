# 21 — Key providers: local, Vault Transit and AWS KMS

> **Course:** [index](00-index.md) · previous: [20 — LangChain](20-langchain.md) · next: [22 — Ed25519 job signing](22-job-signing.md)

## Learning goals

- Explain the difference between a **KEK** (key-encryption key) and a **DEK** (data key) and why only DEKs touch data.
- Plug a remote KMS into an envelope-encryption scheme without changing the ciphertext format.
- Bind a wrapped key to its context with AAD (Vault `associated_data`, AWS `EncryptionContext`).
- Make a system **fail closed** when production is configured with a development key provider.
- Rotate a KEK and re-wrap stored secrets without ever decrypting them in bulk.

## Files covered

| File | What it does |
|---|---|
| `backend/internal/kms/kms.go` | `KEK` and `Signer` interfaces, `FailClosed`, status |
| `backend/internal/kms/vault.go` | Vault Transit client, KEK and Ed25519 signer |
| `backend/internal/kms/aws.go` | AWS KMS KEK and Ed25519 signer |
| `backend/internal/kms/setup.go` | builds providers from `FLOWPILOT_*` settings |
| `backend/internal/secrets/envelope.go` | keyring with local and remote KEKs |
| `backend/internal/keymgmt/rewrap.go` | re-wrap pass shared by the admin API and `fpctl rewrap` |
| `ai-workers/flowpilot_workers/kms.py` | the worker's Vault/AWS unwrap (wire-compatible) |

## Concepts first

**Envelope encryption** (lesson 12) encrypts each secret with a fresh random
32-byte DEK, then encrypts ("wraps") the DEK with a long-lived KEK. Only the
small wrapped DEK depends on the KEK, so moving the KEK into a KMS costs one
KMS call per secret, and rotating it means re-wrapping DEKs, not re-encrypting data.

**A KMS** (Key Management Service) keeps the KEK inside its own boundary and
offers `encrypt`/`decrypt` (and `sign`) as API calls. The key never leaves:
an attacker who steals the database and the app's config still needs a live,
authorised KMS session. Two are supported:

- **Vault Transit** — `POST /v1/transit/encrypt/<key>` with base64 `plaintext`
  and `associated_data` returns `vault:v<N>:<base64>`. `N` is the key version;
  old versions keep decrypting after `rotate`.
- **AWS KMS** — `Encrypt`/`Decrypt` with an `EncryptionContext` map. The
  context is authenticated (decrypt fails if it differs) and shows up in
  CloudTrail, so it must not contain secrets.

**AAD binding.** FlowPilot wraps every DEK with the label
`fp-dek:<kid>:<context>` (e.g. `provider:<id>`). Moving a wrapped key to
another row makes unwrap fail. With a KMS the label is sent as AAD
(Vault) or encryption context (AWS) so the KMS enforces the same rule.

**Fail closed.** A misconfiguration should stop the process, not silently
downgrade. The local provider is fine on a laptop; in `FLOWPILOT_ENV=production`
it is refused at start-up.

## The code, walked through

### Two small interfaces

<!-- excerpt path="backend/internal/kms/kms.go" from="type KEK interface" to="^}" -->
`backend/internal/kms/kms.go` lines 26–30

```go
type KEK interface {
	ID() string
	Wrap(ctx context.Context, dek, aad []byte) ([]byte, error)
	Unwrap(ctx context.Context, wrapped, aad []byte) ([]byte, error)
}
```
<!-- /excerpt -->

The keyring only needs `Wrap`/`Unwrap`; the workflow and job signers only
need `Sign` plus the public keys they should trust. Anything that implements
these — a test fake, Vault, AWS — plugs in.

### Refusing dev providers in production

<!-- excerpt path="backend/internal/kms/kms.go" from="func FailClosed(" to="^}" -->
`backend/internal/kms/kms.go` lines 66–81

```go
func FailClosed(production bool, kekProvider, signingProvider string) error {
	if !production {
		return nil
	}
	var errs []error
	for name, p := range map[string]string{"FLOWPILOT_KMS_PROVIDER": kekProvider, "FLOWPILOT_SIGNING_PROVIDER": signingProvider} {
		switch p {
		case Vault, AWSKMS:
		case Local, "":
			errs = append(errs, fmt.Errorf("%s=%q: %w", name, p, ErrDevProvider))
		default:
			errs = append(errs, fmt.Errorf("%s=%q: unknown provider", name, p))
		}
	}
	return errors.Join(errs...)
}
```
<!-- /excerpt -->

`config.Load` calls this too, so `FLOWPILOT_ENV=production` with
`FLOWPILOT_KMS_PROVIDER=local` never reaches `main`. Empty counts as local.

### Vault: wrap with associated data

<!-- excerpt path="backend/internal/kms/vault.go" from="func (k *VaultKEK) Wrap(" to="^}" -->
`backend/internal/kms/vault.go` lines 108–123

```go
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
```
<!-- /excerpt -->

1. The DEK and the AAD are base64-encoded as Vault's API requires.
2. The response must start with `vault:v` — anything else is treated as an error, not stored.
3. The stored `wk` field is base64 of this string (see `wrapActive` below).

The client (`NewVaultClient`) requires `https` outside development, refuses
credentials in the URL and **does not follow redirects** (a redirect could
send the token elsewhere). Errors carry the path and HTTP status only — never
the response body, which can echo request data.

### AWS: the encryption context

<!-- excerpt path="backend/internal/kms/aws.go" from="func aadContext(" to="^}" -->
`backend/internal/kms/aws.go` lines 25–27

```go
func aadContext(aad []byte) map[string]string {
	return map[string]string{"flowpilot-aad": base64.StdEncoding.EncodeToString(aad)}
}
```
<!-- /excerpt -->

The AAD label is base64-encoded into a single context key. KMS rejects a
decrypt whose context differs — the same binding as AES-GCM AAD.

### The keyring picks local or remote per envelope

<!-- excerpt path="backend/internal/secrets/envelope.go" from="func (k *Keyring) wrapActive(" to="^}" -->
`backend/internal/secrets/envelope.go` lines 117–140

```go
func (k *Keyring) wrapActive(env *envelope, dek []byte, aad string) error {
	label := []byte("fp-dek:" + k.active + ":" + aad)
	env.KID = k.active
	if r, ok := k.remote[k.active]; ok {
		ctx, cancel := context.WithTimeout(context.Background(), kmsTimeout)
		defer cancel()
		wk, err := r.Wrap(ctx, dek, label)
		if err != nil {
			return err
		}
		env.WrapNonce, env.WrappedDEK = "", b64(wk)
		return nil
	}
	kek, err := gcm(k.keys[k.active])
	if err != nil {
		return err
	}
	wn, err := randBytes(kek.NonceSize())
	if err != nil {
		return err
	}
	env.WrapNonce, env.WrappedDEK = b64(wn), b64(kek.Seal(nil, wn, dek, label))
	return nil
}
```
<!-- /excerpt -->

Remote envelopes leave `wn` (the wrap nonce) empty — the KMS manages its own
nonces. The envelope's `kid` (`vault:fp-kek`, `awskms:alias/fp`, or `k1`)
says who can unwrap it, so old local envelopes stay readable after you
switch the active KEK to a KMS.

### Re-wrapping stored keys

<!-- excerpt path="backend/internal/keymgmt/rewrap.go" from="func RewrapProviders(" to="^}" -->
`backend/internal/keymgmt/rewrap.go` lines 27–65

```go
func RewrapProviders(ctx context.Context, st store.Store, kr *secrets.Keyring, dryRun bool, all ...bool) (Report, error) {
	force := len(all) > 0 && all[0]
	rep := Report{ActiveKEK: kr.ActiveID(), Before: map[string]int{}}
	list, err := st.ListProviders(ctx)
	if err != nil {
		return rep, err
	}
	var errs []error
	for _, p := range list {
		full, err := st.GetProvider(ctx, p.ID)
		if err != nil || full.EncryptedKey == "" {
			continue
		}
		kid := secrets.EnvelopeKeyID(full.EncryptedKey)
		rep.Before[kid]++
		if kid == rep.ActiveKEK && !force {
			rep.Current++
			continue
		}
		if dryRun {
			continue
		}
		rw := kr.Rewrap
		if force {
			rw = kr.RewrapAlways
		}
		next, err := rw(full.EncryptedKey, "provider:"+p.ID)
		if err == nil {
			err = st.SwapProviderKey(ctx, p.ID, full.EncryptedKey, next)
		}
		if err != nil {
			rep.Failed++
			errs = append(errs, errors.New("provider "+p.ID+": re-wrap failed"))
			continue
		}
		rep.Rewrapped++
	}
	return rep, errors.Join(errs...)
}
```
<!-- /excerpt -->

- Only the DEK is re-wrapped; plaintext provider keys exist in memory only inside `Rewrap`.
- `SwapProviderKey` is a compare-and-swap (`WHERE encrypted_key = old`), so a concurrent edit is never overwritten.
- `--all` re-wraps envelopes that already name the active kid: after a Vault
  `rotate` the kid is unchanged but the newest key version should be used.

## Why it is designed this way

- **Interfaces over SDK types** keep the crypto core testable: unit tests use an
  in-memory AWS fake; live tests hit a real Vault dev server and LocalStack.
- **The DEK format did not change.** A KMS is a different *wrapper*, so the
  Python worker only needed an `unwrap` call, not a new format.
- **Vault via plain HTTP, not the Vault SDK:** three endpoints, fewer
  dependencies, and full control over redirects and error text.

## Security notes

| Risk | Control | Evidence |
|---|---|---|
| Production started with dev keys | `FailClosed` in `config.Load` and `kms.Build` | `TestSecKMSFailClosedInProduction`, `TestSecProductionFailsClosed` |
| Wrapped DEK replayed into another row | AAD / encryption context | `TestAWSKEKAndSigner`, `TestLiveVaultTransit`, `test_aws_kek_envelope_roundtrip_and_aad_binding` |
| Vault token sent to a redirect target or leaked in errors/logs | no redirects, status-only errors, redacted `String()` | `TestSecVaultClientNoRedirectNoLeak` |
| Migration loses data | old local kids keep decrypting; CAS re-wrap | `TestLiveRewrapLocalToVault` |

**Residual risk (stated honestly):** workers still need *decrypt* rights on the
KEK to read provider API keys. With Vault, give workers a token whose policy
allows only `transit/decrypt/<key>` and `transit/encrypt/<key>`; the KMS then
gives you an audit trail and instant revocation, but a compromised worker can
still decrypt while its token is valid.

## Try it

```bash
docker run -d --name fp-vault -p 127.0.0.1:8201:8200 -e VAULT_DEV_ROOT_TOKEN_ID=dev-only hashicorp/vault:1.21
export VAULT_ADDR=http://127.0.0.1:8201 VAULT_TOKEN=dev-only
vault secrets enable transit
vault write -f transit/keys/fp-kek type=aes256-gcm96
vault write -f transit/keys/fp-sign type=ed25519
printf dev-only > /tmp/vault.token
cd backend && FLOWPILOT_TEST_VAULT_ADDR=$VAULT_ADDR FLOWPILOT_TEST_VAULT_TOKEN_FILE=/tmp/vault.token \
  go test -run Live -v ./internal/kms ./internal/keymgmt
```

Expected: `TestLiveVaultTransit` and `TestLiveRewrapLocalToVault` pass.
**Break it:** in `VaultKEK.Unwrap` send `associated_data` of an empty string —
the "wrong associated_data" assertion fails because Vault would then accept
any context. Revert.

## Recap

- KEKs wrap DEKs; data is only ever touched by DEKs.
- Vault Transit and AWS KMS plug in behind a two-method interface and enforce the AAD binding themselves.
- Production refuses local key providers at start-up.
- Rotation = new KEK version + `fpctl rewrap [--all]`; never a bulk decrypt-and-store.
