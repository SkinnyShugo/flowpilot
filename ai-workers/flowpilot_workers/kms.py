"""Remote key-encryption keys (KEKs) for envelope encryption.

Wire-compatible with backend/internal/kms: the wrapped DEK ("wk") is
base64(provider ciphertext) and the AAD is "fp-dek:<kid>:<context>".

* Vault Transit: kid "vault:<key>"; associated_data = base64(aad).
  Uses the standard library only; https is required unless allow_http
  (dev / tests). Redirects are refused and errors never carry bodies.
* AWS KMS: kid "awskms:<key>"; EncryptionContext {"flowpilot-aad": b64(aad)}.
  Needs the optional extra: pip install 'flowpilot-workers[awskms]'.
"""
from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Protocol


class KMSError(Exception):
    """Generic KMS failure (no key material, plaintext or response bodies)."""


class KEK(Protocol):
    id: str

    def wrap(self, dek: bytes, aad: bytes) -> bytes: ...

    def unwrap(self, wrapped: bytes, aad: bytes) -> bytes: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # noqa: ANN002, ANN003
        return None


class VaultKEK:
    def __init__(self, addr: str, key: str, token: str, mount: str = "transit", allow_http: bool = False,
                 timeout: float = 10.0) -> None:
        u = urllib.parse.urlparse(addr)
        if u.scheme not in ("https", "http") or not u.netloc:
            raise KMSError("VAULT_ADDR must be an http(s) URL")
        if u.scheme == "http" and not allow_http:
            raise KMSError("VAULT_ADDR must use https outside development")
        if not token:
            raise KMSError("VAULT_TOKEN or VAULT_TOKEN_FILE is required")
        if not key:
            raise KMSError("FLOWPILOT_KMS_KEY (Vault Transit key name) is required")
        self._base = addr.rstrip("/") + "/v1/" + urllib.parse.quote(mount.strip("/")) + "/"
        self._token, self._key, self._timeout = token, key, timeout
        self._opener = urllib.request.build_opener(_NoRedirect)
        self.id = "vault:" + key

    def __repr__(self) -> str:  # never show the token
        return f"VaultKEK(id={self.id!r})"

    def _post(self, op: str, body: dict) -> dict:
        req = urllib.request.Request(self._base + op + "/" + urllib.parse.quote(self._key, safe=""),
                                     data=json.dumps(body).encode(), method="POST",
                                     headers={"X-Vault-Token": self._token, "Content-Type": "application/json"})
        try:
            # Scheme validated in __init__ (https, or http only when explicitly allowed).
            with self._opener.open(req, timeout=self._timeout) as resp:  # nosec B310
                return json.loads(resp.read())["data"]
        except urllib.error.HTTPError as e:
            raise KMSError(f"vault {op}: HTTP {e.code}") from None
        except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
            raise KMSError(f"vault {op}: request failed") from None

    def wrap(self, dek: bytes, aad: bytes) -> bytes:
        ct = self._post("encrypt", {"plaintext": base64.b64encode(dek).decode(),
                                    "associated_data": base64.b64encode(aad).decode()}).get("ciphertext", "")
        if not ct.startswith("vault:v"):
            raise KMSError("vault encrypt: unexpected ciphertext")
        return ct.encode()

    def unwrap(self, wrapped: bytes, aad: bytes) -> bytes:
        pt = self._post("decrypt", {"ciphertext": wrapped.decode(), "associated_data": base64.b64encode(aad).decode()})
        return base64.b64decode(pt.get("plaintext", ""), validate=True)


class AWSKEK:
    def __init__(self, key_id: str, client=None) -> None:  # noqa: ANN001
        if not key_id:
            raise KMSError("FLOWPILOT_KMS_KEY (AWS KMS key id/ARN/alias) is required")
        if client is None:
            try:
                import boto3  # type: ignore[import-not-found]
            except ImportError:
                raise KMSError("AWS KMS needs: pip install 'flowpilot-workers[awskms]'") from None
            client = boto3.client("kms")  # default credential chain; honours AWS_ENDPOINT_URL
        self._c, self._key, self.id = client, key_id, "awskms:" + key_id

    def __repr__(self) -> str:
        return f"AWSKEK(id={self.id!r})"

    @staticmethod
    def _ctx(aad: bytes) -> dict:
        return {"flowpilot-aad": base64.b64encode(aad).decode()}

    def wrap(self, dek: bytes, aad: bytes) -> bytes:
        try:
            return self._c.encrypt(KeyId=self._key, Plaintext=dek, EncryptionContext=self._ctx(aad))["CiphertextBlob"]
        except Exception:  # noqa: BLE001
            raise KMSError("aws kms encrypt failed") from None

    def unwrap(self, wrapped: bytes, aad: bytes) -> bytes:
        try:
            return self._c.decrypt(KeyId=self._key, CiphertextBlob=wrapped, EncryptionContext=self._ctx(aad))["Plaintext"]
        except Exception:  # noqa: BLE001
            raise KMSError("aws kms decrypt failed") from None


def _vault_token() -> str:
    f = os.environ.get("VAULT_TOKEN_FILE")
    if f:
        with open(f, encoding="utf-8") as fh:
            return fh.read().strip()
    return os.environ.get("VAULT_TOKEN", "")


def kek_from_env() -> Optional[KEK]:
    """Returns the configured remote KEK, or None for local master keys."""
    provider = os.environ.get("FLOWPILOT_KMS_PROVIDER", "local")
    production = os.environ.get("FLOWPILOT_ENV") == "production"
    if provider == "local":
        if production:
            raise KMSError("FLOWPILOT_KMS_PROVIDER=local is a development provider and is refused in production")
        return None
    key = os.environ.get("FLOWPILOT_KMS_KEY", "")
    if provider == "vault":
        return VaultKEK(os.environ.get("VAULT_ADDR", ""), key, _vault_token(),
                        os.environ.get("FLOWPILOT_VAULT_TRANSIT_MOUNT", "transit"), allow_http=not production)
    if provider == "awskms":
        return AWSKEK(key)
    raise KMSError(f"unknown FLOWPILOT_KMS_PROVIDER {provider!r}")
