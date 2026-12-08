import pytest

from flowpilot_workers.crypto import CryptoError, Keyring

K1 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="  # test-only key bytes 0..31
K2 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
# Produced by backend/internal/secrets (Go) with k1=K1, aad "provider:vector".
GO_VECTOR = "fpenc:v1:eyJraWQiOiJrMSIsInduIjoiMHJJaEpSUnE5eUdqSXZMUiIsIndrIjoiaHdGYUxqazJMNWQ1aTNPNndmN0pXOWhsVVdlS0NYMHl2OUNUNW9vYlVaYlJFOW11OFVpTzJjalpuQzdUbFFacyIsIm4iOiJSOXdodi9mSjN1WFJuenljIiwiY3QiOiJBVXgxK1VybHE1aTJGNnNlYWhOZGJrY2M0SE9Oa3JMYzVLZUdpMXc9In0"


def kr(spec=f"k1:{K1}", active="k1"):
    return Keyring.parse(spec, active)


def test_roundtrip_and_aad_binding():
    k = kr()
    env = k.encrypt(b"sk-secret", "provider:a")
    assert "sk-secret" not in env
    assert k.decrypt(env, "provider:a") == b"sk-secret"
    with pytest.raises(CryptoError):
        k.decrypt(env, "provider:b")


def test_go_interop():
    assert kr().decrypt(GO_VECTOR, "provider:vector") == b"hello-from-go"


def test_wrong_key_and_tamper():
    env = kr().encrypt(b"x", "c")
    with pytest.raises(CryptoError):
        kr(f"k1:{K2}").decrypt(env, "c")
    tampered = env[:-6] + ("A" if env[-6] != "A" else "B") + env[-5:]
    with pytest.raises(CryptoError):
        kr().decrypt(tampered, "c")
    with pytest.raises(CryptoError):
        kr().decrypt("not-an-envelope", "c")


def test_rotation_reads_old_keys():
    env = kr().encrypt(b"old", "c")
    both = kr(f"k1:{K1},k2:{K2}", "k2")
    assert both.decrypt(env, "c") == b"old"


def test_nonce_uniqueness():
    import base64, json
    k = kr()
    nonces = set()
    for _ in range(300):
        body = k.encrypt(b"same", "c")[len("fpenc:v1:"):]
        env = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        assert env["n"] not in nonces
        nonces.add(env["n"])


def test_bad_keyring():
    with pytest.raises(CryptoError):
        Keyring.parse("k1:c2hvcnQ=", "k1")
    with pytest.raises(CryptoError):
        Keyring.parse(f"k1:{K1}", "missing")
