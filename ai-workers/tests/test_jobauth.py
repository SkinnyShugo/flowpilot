import pytest

from flowpilot_workers.jobauth import JobAuth, JobAuthError, MemoryNonces

KEY = b"k" * 32


def test_go_interop_mac():
    # Must equal backend/internal/secrets TestJobAuthPythonInterop.
    assert JobAuth(KEY)._mac("1700000000", "abcd", '{"x":1}') == "f920da1a9a922cd57350e2a2b749a2ded1bda8efcfff7ba0bd5e9958be0999b7"


def test_sign_verify_replay_tamper_stale():
    a = JobAuth(KEY, MemoryNonces())
    m = a.sign('{"id":"1"}')
    assert a.verify(m) == '{"id":"1"}'
    with pytest.raises(JobAuthError, match="replayed"):
        a.verify(m)
    m2 = a.sign('{"id":"2"}')
    m2["payload"] = '{"id":"evil"}'
    with pytest.raises(JobAuthError, match="signature"):
        a.verify(m2)
    old = JobAuth(KEY, now=lambda: 1000.0).sign("{}")
    with pytest.raises(JobAuthError, match="stale"):
        a.verify(old)
    with pytest.raises(JobAuthError):
        a.verify({"payload": "x"})


def test_short_key_rejected():
    with pytest.raises(JobAuthError):
        JobAuth(b"short")
