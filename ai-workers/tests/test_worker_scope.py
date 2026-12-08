"""Scoped worker identities: result signing with the worker's own key, and
refusal of jobs for another tenant."""
import json
import logging

from flowpilot_workers import worker
from flowpilot_workers.jobauth import JobAuth, MemoryNonces, ResultSigner, worker_key

MASTER = bytes(range(32))  # deterministic, non-secret test input


def test_worker_key_matches_go_derivation():
    # Same vector as backend/internal/secrets TestWorkerKeyVector.
    want = "5340bdb4fc263341f230f973ade0d1f15731f43ff45f1bb1f489a77d80b2990d"
    assert worker_key(MASTER, "acme", "w1").hex() == want


def test_result_signer_verifies_only_with_own_key():
    k = worker_key(MASTER, "acme", "w1")
    m = ResultSigner("w1", k).sign('{"job_id":"j"}')
    assert m["kid"] == "w1"
    assert JobAuth(k, MemoryNonces()).verify(m) == '{"job_id":"j"}'
    import pytest
    from flowpilot_workers.jobauth import JobAuthError
    with pytest.raises(JobAuthError):  # the shared master key does not verify it
        JobAuth(MASTER, MemoryNonces()).verify(dict(m, nonce=m["nonce"]))
    assert "REDACTED" in repr(ResultSigner("w1", k))


class FakeRedis:
    def __init__(self):
        self.pushed = []

    def rpush(self, key, val):
        self.pushed.append((key, val))

    def expire(self, *a):
        pass

    def pipeline(self):
        return self

    def execute(self):
        pass


def _fields(auth, job):
    return {"msg": json.dumps(auth.sign(json.dumps(job)))}


def test_process_signs_with_worker_key_and_rejects_other_tenant(monkeypatch):
    auth = JobAuth(MASTER, MemoryNonces())
    signer = ResultSigner("w1", worker_key(MASTER, "acme", "w1"))
    monkeypatch.setattr(worker, "handle", lambda job, kr: worker.Result(job_id=job.id, ok=True))
    r, log = FakeRedis(), logging.getLogger("t")
    worker.process(r, auth, None, _fields(auth, {"id": "j1", "type": "ai.complete", "tenant": "globex"}), log, signer, "acme")
    assert r.pushed == [], "a job for another tenant must not be processed"
    worker.process(r, auth, None, _fields(auth, {"id": "j2", "type": "ai.complete", "tenant": "acme"}), log, signer, "acme")
    (key, raw), = r.pushed
    msg = json.loads(raw)
    assert key.endswith("j2") and msg["kid"] == "w1"
    assert json.loads(msg["payload"])["worker_id"] == "w1"
