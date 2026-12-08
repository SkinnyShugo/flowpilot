# 12 — Python crypto: AES-GCM envelopes

> **Course:** [index](00-index.md) · previous: [11](11-providers-plugins.md) · next: [13 — TensorFlow anomaly module](13-tensorflow-anomaly.md)

## Learning goals

- Explain authenticated encryption (AEAD), nonces and associated data (AAD).
- Implement envelope encryption: a fresh data key per message, wrapped by a master key.
- Rotate master keys with key ids.
- Keep two languages wire-compatible with shared test vectors.

## Files covered

| File | What it does |
|---|---|
| `ai-workers/flowpilot_workers/crypto.py` | Python `Keyring` |
| `backend/internal/secrets/envelope.go` | the Go twin |
| `ai-workers/tests/test_crypto.py` | interop + tamper tests |

## Concepts first

**AES-GCM** encrypts *and* authenticates: decryption fails (`InvalidTag`) if a
single bit of ciphertext, nonce or AAD changed. Never write your own
"encrypt then hash".

**Nonce.** 12 bytes that must **never repeat** under the same key. Random
nonces are safe here because every message gets a fresh data key.

**AAD (associated data).** Authenticated but not encrypted context. Binding
`provider:<id>` means a ciphertext copied from provider A to provider B's row
fails to decrypt.

**Envelope encryption.** Encrypt data with a random **DEK**; encrypt the DEK
with the **master key** (KEK). Rotating the KEK only re-wraps DEKs, and the
KEK touches very little data.

**Python `dataclass`.** `@dataclass` generates `__init__`/`__repr__` from
annotated fields; `field(default_factory=dict)` avoids the shared mutable
default bug.

## The code, walked through

<!-- excerpt path="ai-workers/flowpilot_workers/crypto.py" from="    def encrypt(self, plaintext: bytes, aad: str) -> str:" to="^        return PREFIX" -->
`ai-workers/flowpilot_workers/crypto.py` lines 86–103

```python
    def encrypt(self, plaintext: bytes, aad: str) -> str:
        dek = AESGCM.generate_key(bit_length=256)
        n = os.urandom(12)
        ct = AESGCM(dek).encrypt(n, plaintext, aad.encode())
        label = f"fp-dek:{self.active}:{aad}".encode()
        r = self.remote.get(self.active)
        if r is not None:
            try:
                wk = r.wrap(dek, label)
            except KMSError:
                raise CryptoError("encryption failed") from None
            env = {"kid": self.active, "wk": _b64(wk), "n": _b64(n), "ct": _b64(ct)}
        else:
            wn = os.urandom(12)
            wk = AESGCM(self.keys[self.active]).encrypt(wn, dek, label)
            env = {"kid": self.active, "wn": _b64(wn), "wk": _b64(wk), "n": _b64(n), "ct": _b64(ct)}
        raw = json.dumps(env, separators=(",", ":")).encode()
        return PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")
```
<!-- /excerpt -->

1. `AESGCM.generate_key(256)` — a fresh DEK.
2. Encrypt the plaintext with the DEK, random nonce `n`, AAD = context.
3. Wrap the DEK with the active master key, another nonce `wn`, and AAD
   `fp-dek:<kid>:<context>` — so a wrapped DEK is bound to its key id *and*
   context.
4. Compact JSON → base64url → `fpenc:v1:` prefix (versioned format).

<!-- excerpt path="ai-workers/flowpilot_workers/crypto.py" from="    def decrypt(self, envelope: str, aad: str) -> bytes:" to="^            raise CryptoError\(\"decryption failed\"\)" -->
`ai-workers/flowpilot_workers/crypto.py` lines 105–130

```python
    def decrypt(self, envelope: str, aad: str) -> bytes:
        if not envelope.startswith(PREFIX):
            raise CryptoError("not a FlowPilot v1 envelope")
        body = envelope[len(PREFIX):]
        try:
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            env = json.loads(raw)
            label = f"fp-dek:{env['kid']}:{aad}".encode()
            r = self.remote.get(env["kid"])
            if r is not None:
                try:
                    dek = r.unwrap(_unb64(env["wk"]), label)
                except KMSError:
                    raise CryptoError("decryption failed") from None
                if len(dek) != 32:
                    raise CryptoError("decryption failed")
                return AESGCM(dek).decrypt(_unb64(env["n"]), _unb64(env["ct"]), aad.encode())
            key = self.keys.get(env["kid"])
            if key is None:
                raise CryptoError("unknown key id")
            dek = AESGCM(key).decrypt(_unb64(env["wn"]), _unb64(env["wk"]), label)
            return AESGCM(dek).decrypt(_unb64(env["n"]), _unb64(env["ct"]), aad.encode())
        except CryptoError:
            raise
        except (InvalidTag, KeyError, ValueError, TypeError) as e:
            raise CryptoError("decryption failed") from None
```
<!-- /excerpt -->

The `kid` selects the master key, so old envelopes keep working after you add
`k2` and switch `FLOWPILOT_ACTIVE_KEY_ID`. Every failure becomes the same
generic `CryptoError` (no oracle about *which* step failed), `from None`.

<!-- excerpt path="ai-workers/flowpilot_workers/crypto.py" from="    def parse(cls, spec: str, active: str" to="^        return kr" -->
`ai-workers/flowpilot_workers/crypto.py` lines 47–71

```python
    def parse(cls, spec: str, active: str, remote: Optional[KEK] = None) -> "Keyring":
        kr = cls(active=active)
        if remote is not None:
            kr.remote[remote.id] = remote
            kr.active = remote.id
        for part in (p.strip() for p in spec.split(",")):
            if not part:
                continue
            kid, sep, b64 = part.partition(":")
            if not sep or not kid:
                raise CryptoError("master key entries must be kid:base64key")
            try:
                key = _unb64(b64)
            except Exception as e:  # noqa: BLE001
                raise CryptoError(f"master key {kid!r}: invalid base64") from e
            if len(key) != 32:
                raise CryptoError(f"master key {kid!r} must be 32 bytes")
            kr.keys[kid] = key
        if remote is not None:
            return kr
        if not kr.keys:
            raise CryptoError("no master keys configured")
        if active not in kr.keys:
            raise CryptoError("active key id not in keyring")
        return kr
```
<!-- /excerpt -->

`kid:base64,kid:base64` with strict validation: 32-byte keys only, the
active id must exist.

## Why it is designed this way

The Go API encrypts provider keys and job payloads; the Python worker
decrypts them. Same format, same AAD strings, and a test vector in both suites
proves compatibility on every CI run.

## Security notes

Tests: `test_crypto.py` (Go-produced envelope decrypts; wrong AAD, wrong key,
tampered byte all fail), Go `TestEnvelopeTamperWrongKeyAndNonceUniqueness`.
Master keys come from env/`*_FILE` only; in production use a KMS (SECURITY.md).

## Try it

```python
import os, base64
from flowpilot_workers.crypto import Keyring
kr = Keyring.parse("k1:" + base64.b64encode(os.urandom(32)).decode(), "k1")
env = kr.encrypt(b"hello", "provider:p1")
print(env[:40], kr.decrypt(env, "provider:p1"))
kr.decrypt(env, "provider:p2")   # -> CryptoError: decryption failed
```

## Recap

- AES-GCM = confidentiality + integrity; nonces never repeat per key.
- AAD binds ciphertext to its context.
- Envelopes: DEK per message, KEK with a key id, versioned prefix.
- One wire format, two languages, shared vectors.
