"""AES-256-GCM envelope encryption, wire-compatible with backend/internal/secrets.

Envelope: "fpenc:v1:" + base64url(JSON{kid, wn, wk, n, ct}) where a random
32-byte data key (DEK) encrypts the plaintext with AAD=context, and the DEK
is wrapped by the master key `kid` with AAD="fp-dek:<kid>:<context>".

Only the `cryptography` library is used (AESGCM); no custom primitives.
Secrets are never logged: exceptions carry no key material or plaintext.
"""
from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from typing import Dict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "fpenc:v1:"


class CryptoError(Exception):
    """Raised on any decryption/format failure (deliberately generic)."""


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


@dataclass
class Keyring:
    keys: Dict[str, bytes] = field(default_factory=dict)
    active: str = ""

    @classmethod
    def parse(cls, spec: str, active: str) -> "Keyring":
        kr = cls(active=active)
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
        if not kr.keys:
            raise CryptoError("no master keys configured")
        if active not in kr.keys:
            raise CryptoError("active key id not in keyring")
        return kr

    @classmethod
    def from_env(cls) -> "Keyring":
        spec = os.environ.get("FLOWPILOT_MASTER_KEYS", "")
        f = os.environ.get("FLOWPILOT_MASTER_KEYS_FILE")
        if f:
            with open(f, encoding="utf-8") as fh:
                spec = fh.read().strip()
        return cls.parse(spec, os.environ.get("FLOWPILOT_ACTIVE_KEY_ID", ""))

    def encrypt(self, plaintext: bytes, aad: str) -> str:
        dek = AESGCM.generate_key(bit_length=256)
        n = os.urandom(12)
        ct = AESGCM(dek).encrypt(n, plaintext, aad.encode())
        wn = os.urandom(12)
        wk = AESGCM(self.keys[self.active]).encrypt(wn, dek, f"fp-dek:{self.active}:{aad}".encode())
        env = {"kid": self.active, "wn": _b64(wn), "wk": _b64(wk), "n": _b64(n), "ct": _b64(ct)}
        raw = json.dumps(env, separators=(",", ":")).encode()
        return PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def decrypt(self, envelope: str, aad: str) -> bytes:
        if not envelope.startswith(PREFIX):
            raise CryptoError("not a FlowPilot v1 envelope")
        body = envelope[len(PREFIX):]
        try:
            raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            env = json.loads(raw)
            key = self.keys.get(env["kid"])
            if key is None:
                raise CryptoError("unknown key id")
            dek = AESGCM(key).decrypt(_unb64(env["wn"]), _unb64(env["wk"]), f"fp-dek:{env['kid']}:{aad}".encode())
            return AESGCM(dek).decrypt(_unb64(env["n"]), _unb64(env["ct"]), aad.encode())
        except CryptoError:
            raise
        except (InvalidTag, KeyError, ValueError, TypeError) as e:
            raise CryptoError("decryption failed") from None
