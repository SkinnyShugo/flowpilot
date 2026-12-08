"""Remote KEK support in the worker keyring (Vault Transit / AWS KMS)."""
import base64
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from flowpilot_workers.crypto import CryptoError, Keyring
from flowpilot_workers.kms import AWSKEK, KMSError, VaultKEK, kek_from_env


class FakeKMS:
    """boto3-shaped fake: AES-GCM bound to the encryption context."""

    def __init__(self):
        self.k = AESGCM(AESGCM.generate_key(bit_length=256))

    def encrypt(self, KeyId, Plaintext, EncryptionContext):  # noqa: N803
        n = os.urandom(12)
        return {"CiphertextBlob": n + self.k.encrypt(n, Plaintext, repr(sorted(EncryptionContext.items())).encode())}

    def decrypt(self, KeyId, CiphertextBlob, EncryptionContext):  # noqa: N803
        b = CiphertextBlob
        return {"Plaintext": self.k.decrypt(b[:12], b[12:], repr(sorted(EncryptionContext.items())).encode())}


def test_aws_kek_envelope_roundtrip_and_aad_binding():
    kr = Keyring.parse("", "", AWSKEK("alias/fp", client=FakeKMS()))
    env = kr.encrypt(b"sk-test", "provider:p1")
    assert kr.active == "awskms:alias/fp"
    assert kr.decrypt(env, "provider:p1") == b"sk-test"
    with pytest.raises(CryptoError):
        kr.decrypt(env, "provider:p2")


def test_local_keys_still_read_old_envelopes_after_moving_to_kms():
    spec = "k1:" + base64.b64encode(b"\x01" * 32).decode()
    old = Keyring.parse(spec, "k1").encrypt(b"old", "ctx")
    kr = Keyring.parse(spec, "k1", AWSKEK("alias/fp", client=FakeKMS()))
    assert kr.decrypt(old, "ctx") == b"old"
    assert kr.active.startswith("awskms:")


def test_vault_requires_https_outside_dev_and_never_shows_token(monkeypatch):
    with pytest.raises(KMSError):
        VaultKEK("http://vault:8200", "fp", "tok")
    v = VaultKEK("https://vault:8200", "fp", "s.not-a-real-token")
    assert "not-a-real" not in repr(v)
    monkeypatch.setenv("FLOWPILOT_ENV", "production")
    monkeypatch.setenv("FLOWPILOT_KMS_PROVIDER", "local")
    with pytest.raises(KMSError, match="refused in production"):
        kek_from_env()


@pytest.mark.skipif(not os.environ.get("FLOWPILOT_TEST_VAULT_ADDR"), reason="FLOWPILOT_TEST_VAULT_ADDR not set")
def test_live_vault_transit_envelope():
    with open(os.environ["FLOWPILOT_TEST_VAULT_TOKEN_FILE"], encoding="utf-8") as fh:
        tok = fh.read().strip()
    kr = Keyring.parse("", "", VaultKEK(os.environ["FLOWPILOT_TEST_VAULT_ADDR"], "fp-kek", tok, allow_http=True))
    env = kr.encrypt(b"secret", "provider:v")
    assert kr.decrypt(env, "provider:v") == b"secret"
    with pytest.raises(CryptoError):
        kr.decrypt(env, "provider:w")
