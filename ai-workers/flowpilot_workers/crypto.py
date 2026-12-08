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
from typing import Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .kms import KEK, KMSError, kek_from_env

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
    # remote: kid -> KMS KEK (Vault Transit / AWS KMS). When set it is the
    # active key; local keys (if any) only decrypt older envelopes.
    remote: Dict[str, KEK] = field(default_factory=dict)

    @classmethod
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

    @classmethod
    def from_env(cls) -> "Keyring":
        spec = os.environ.get("FLOWPILOT_MASTER_KEYS", "")
        f = os.environ.get("FLOWPILOT_MASTER_KEYS_FILE")
        if f:
            with open(f, encoding="utf-8") as fh:
                spec = fh.read().strip()
        try:
            remote = kek_from_env()
        except KMSError as e:
            raise CryptoError(str(e)) from None
        return cls.parse(spec, os.environ.get("FLOWPILOT_ACTIVE_KEY_ID", ""), remote)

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
