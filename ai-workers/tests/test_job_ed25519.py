"""v2 Ed25519 job verification (interop vector shared with Go TestJobV2Vector)."""
import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from flowpilot_workers.jobauth import (JobAuth, JobAuthError, JobVerifier, MemoryNonces, job_v2_input,
                                       parse_verify_keys)

PUB = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
SIG = "alKiQERwCRnDTsthRKM5/gu4WZ/pWtS4aBFDQ4ao4pWrAv9ZXmP7GPnZ/NMAx2JPKpNH8M9gN5ywMsXICn48Bg=="
VEC = {"payload": '{"id":"j1"}', "ts": "1800000000", "exp": "1800000600", "nonce": "00112233445566778899aabbccddeeff",
       "kid": "jk1", "alg": "ed25519", "sig": SIG}


def verifier(now=1800000100, nonces=None):
    return JobVerifier(parse_verify_keys("jk1=" + PUB), nonces or MemoryNonces(), now=lambda: now)


def test_go_vector_verifies_and_replay_is_refused():
    v = verifier()
    assert v.verify(dict(VEC)) == '{"id":"j1"}'
    with pytest.raises(JobAuthError, match="replayed"):
        v.verify(dict(VEC))


@pytest.mark.parametrize("field,value", [("payload", '{"id":"evil"}'), ("exp", "1800000900"), ("kid", "other"),
                                         ("alg", None), ("nonce", "ff" * 16)])
def test_tampering_is_refused(field, value):
    m = dict(VEC)
    m[field] = value
    with pytest.raises(JobAuthError):
        verifier().verify(m)


def test_expiry_future_and_ttl():
    with pytest.raises(JobAuthError, match="expired"):
        verifier(now=1800000600).verify(dict(VEC))
    with pytest.raises(JobAuthError, match="stale"):
        verifier(now=1800000000 - 400).verify(dict(VEC))
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    m = {"payload": "p", "ts": "100", "exp": str(100 + 3600), "nonce": "aa", "kid": "k", "alg": "ed25519"}
    m["sig"] = base64.b64encode(key.sign(job_v2_input(m["ts"], m["exp"], m["nonce"], "k", "p"))).decode()
    with pytest.raises(JobAuthError, match="stale"):  # TTL above 15 minutes
        JobVerifier(parse_verify_keys("k=" + pub), now=lambda: 200).verify(m)


def test_v1_hmac_job_is_refused_by_ed25519_verifier():
    old = JobAuth(b"k" * 32).sign('{"id":"j1"}')
    with pytest.raises(JobAuthError):
        verifier().verify(old)


def test_bad_verify_keys_config():
    for spec in ("", "nokid", "k=notbase64!", "k=" + base64.b64encode(b"short").decode()):
        with pytest.raises(JobAuthError):
            parse_verify_keys(spec)
