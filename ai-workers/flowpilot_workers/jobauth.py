"""HMAC-SHA256 job message authentication, compatible with
backend/internal/secrets/jobauth.go.

    sig = hex(HMAC-SHA256(key, "fp-job:v1\\n" + ts + "\\n" + nonce + "\\n" + payload))

Verification order: signature (constant time) -> freshness (±5 min) ->
nonce replay check (SET NX with TTL).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from typing import Callable, Dict, Optional, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_SKEW_SECONDS = 300


class JobAuthError(Exception):
    pass


class NonceStore(Protocol):
    def remember(self, nonce: str, ttl_seconds: int) -> bool: ...


class MemoryNonces:
    def __init__(self) -> None:
        self._seen: dict[str, float] = {}

    def remember(self, nonce: str, ttl_seconds: int) -> bool:
        now = time.time()
        self._seen = {k: v for k, v in self._seen.items() if v > now}
        if nonce in self._seen:
            return False
        self._seen[nonce] = now + ttl_seconds
        return True


class RedisNonces:
    """Shares the Go side's key prefix so replays are caught across processes."""

    def __init__(self, client) -> None:  # redis.Redis
        self.r = client

    def remember(self, nonce: str, ttl_seconds: int) -> bool:
        return bool(self.r.set("flowpilot:nonce:" + nonce, 1, nx=True, ex=ttl_seconds))


class JobAuth:
    def __init__(self, key: bytes, nonces: Optional[NonceStore] = None, now: Callable[[], float] = time.time) -> None:
        if len(key) < 32:
            raise JobAuthError("FLOWPILOT_JOB_HMAC_KEY must be at least 32 bytes")
        self._key, self._nonces, self._now = key, nonces, now

    def _mac(self, ts: str, nonce: str, payload: str) -> str:
        msg = f"fp-job:v1\n{ts}\n{nonce}\n{payload}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def sign(self, payload: str) -> dict:
        ts, nonce = str(int(self._now())), secrets.token_hex(16)
        return {"payload": payload, "ts": ts, "nonce": nonce, "sig": self._mac(ts, nonce, payload)}


    def verify(self, msg: dict) -> str:
        try:
            payload, ts, nonce, sig = msg["payload"], msg["ts"], msg["nonce"], msg["sig"]
        except (KeyError, TypeError):
            raise JobAuthError("malformed message") from None
        if not hmac.compare_digest(self._mac(ts, nonce, payload), str(sig)):
            raise JobAuthError("bad signature")
        try:
            age = self._now() - int(ts)
        except ValueError:
            raise JobAuthError("bad timestamp") from None
        if abs(age) > MAX_SKEW_SECONDS:
            raise JobAuthError("stale message")
        if self._nonces is not None and not self._nonces.remember(nonce, 2 * MAX_SKEW_SECONDS):
            raise JobAuthError("replayed nonce")
        return payload


class ResultSigner:
    """Signs results with this worker's OWN scoped key (``FLOWPILOT_WORKER_KEY``,
    derived by ``fpctl worker-key``). The API verifies it against the worker's
    tenant and job-type allow-list, so a worker cannot answer for another
    worker, tenant or job type."""

    def __init__(self, worker_id: str, key: bytes, now: Callable[[], float] = time.time) -> None:
        if not worker_id or len(key) < 32:
            raise JobAuthError("FLOWPILOT_WORKER_ID and a >= 32-byte FLOWPILOT_WORKER_KEY are required")
        self.worker_id, self._key, self._now = worker_id, key, now

    def __repr__(self) -> str:
        return f"ResultSigner(worker_id={self.worker_id!r}, key=[REDACTED])"

    def sign(self, payload: str) -> dict:
        ts, nonce = str(int(self._now())), secrets.token_hex(16)
        msg = f"fp-job:v1\n{ts}\n{nonce}\n{payload}".encode()
        sig = hmac.new(self._key, msg, hashlib.sha256).hexdigest()
        return {"payload": payload, "ts": ts, "nonce": nonce, "sig": sig, "kid": self.worker_id}


def worker_key(master: bytes, tenant: str, worker_id: str) -> bytes:
    """Same derivation as Go secrets.WorkerKey (used by tests and tooling)."""
    return hmac.new(master, f"flowpilot:worker-key:v1\n{tenant}\n{worker_id}".encode(), hashlib.sha256).digest()


# ---- v2: Ed25519-signed jobs (compatible with Go secrets.JobSigner) ----
#
#   input = "fp-job:v2\n" + ts + "\n" + exp + "\n" + nonce + "\n" + kid + "\n" + hex(sha256(payload))
#
# The worker holds only public keys (FLOWPILOT_JOB_VERIFY_KEYS="kid=base64pub,..."),
# so a compromised worker cannot forge jobs.

MAX_JOB_TTL_SECONDS = 15 * 60


def job_v2_input(ts: str, exp: str, nonce: str, kid: str, payload: str) -> bytes:
    digest = hashlib.sha256(payload.encode()).hexdigest()
    return f"fp-job:v2\n{ts}\n{exp}\n{nonce}\n{kid}\n{digest}".encode()


def parse_verify_keys(spec: str) -> Dict[str, Ed25519PublicKey]:
    keys: Dict[str, Ed25519PublicKey] = {}
    for part in (p.strip() for p in (spec or "").split(",")):
        if not part:
            continue
        kid, sep, b64 = part.partition("=")
        if not sep or not kid:
            raise JobAuthError("FLOWPILOT_JOB_VERIFY_KEYS entries must be kid=base64pub")
        try:
            raw = base64.b64decode(b64, validate=True)
            keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
        except Exception:  # noqa: BLE001
            raise JobAuthError(f"verify key {kid!r} is not a base64 Ed25519 public key") from None
    if not keys:
        raise JobAuthError("FLOWPILOT_JOB_VERIFY_KEYS is empty")
    return keys


class JobVerifier:
    """Verifies v2 jobs: alg -> trusted kid -> signature -> ts/exp -> nonce."""

    def __init__(self, keys: Dict[str, Ed25519PublicKey], nonces: Optional[NonceStore] = None,
                 now: Callable[[], float] = time.time) -> None:
        self._keys, self._nonces, self._now = keys, nonces, now

    def verify(self, msg: dict) -> str:
        if not isinstance(msg, dict) or msg.get("alg") != "ed25519":
            raise JobAuthError("bad signature")  # no downgrade to v1 HMAC
        try:
            payload, ts, exp, nonce, sig, kid = (msg["payload"], msg["ts"], msg["exp"], msg["nonce"], msg["sig"], msg["kid"])
        except KeyError:
            raise JobAuthError("malformed message") from None
        pub = self._keys.get(kid)
        if pub is None:
            raise JobAuthError("bad signature")
        try:
            pub.verify(base64.b64decode(sig, validate=True), job_v2_input(ts, exp, nonce, kid, payload))
        except (InvalidSignature, ValueError, TypeError):
            raise JobAuthError("bad signature") from None
        try:
            t, e = int(ts), int(exp)
        except ValueError:
            raise JobAuthError("bad timestamp") from None
        now = self._now()
        if e <= t or e - t > MAX_JOB_TTL_SECONDS or t - now > MAX_SKEW_SECONDS:
            raise JobAuthError("stale message")
        if now >= e:
            raise JobAuthError("expired message")
        if self._nonces is not None and not self._nonces.remember("job:" + nonce, int(e - now) + MAX_SKEW_SECONDS):
            raise JobAuthError("replayed nonce")
        return payload
