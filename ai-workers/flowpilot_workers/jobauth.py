"""HMAC-SHA256 job message authentication, compatible with
backend/internal/secrets/jobauth.go.

    sig = hex(HMAC-SHA256(key, "fp-job:v1\\n" + ts + "\\n" + nonce + "\\n" + payload))

Verification order: signature (constant time) -> freshness (±5 min) ->
nonce replay check (SET NX with TTL).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Callable, Optional, Protocol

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
