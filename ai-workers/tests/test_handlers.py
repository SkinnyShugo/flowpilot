import pytest

from flowpilot_workers import handlers
from flowpilot_workers.crypto import Keyring
from flowpilot_workers.models import Job
from flowpilot_workers.providers import (CompletionRequest, CompletionResult, ProviderAdapter, ProviderConfig,
                                         ProviderError, create, extract_json, kinds, register)
from flowpilot_workers.redact import redact_json

K1 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
KR = Keyring.parse(f"k1:{K1}", "k1")
SEEN = {}


@register("fake")
class Fake(ProviderAdapter):
    remote = False

    def complete(self, req: CompletionRequest) -> CompletionResult:
        SEEN["prompt"], SEEN["key"] = req.prompt, self.cfg.api_key
        if req.json_output:
            return CompletionResult(text='```json\n{"risk": "low", "files": ["a.py"]}\n```', model="fake-1")
        return CompletionResult(text="OK", model="fake-1")


def job(**kw):
    base = {"id": "j1", "type": "ai.complete", "provider": {"id": "p1", "kind": "fake", "model": "m",
            "encrypted_key": KR.encrypt(b"sk-live-123456", "provider:p1")}, "payload": {"prompt": "hi"}}
    base.update(kw)
    return Job.model_validate(base)


def test_builtin_kinds_registered():
    assert {"openai_compatible", "anthropic", "gemini", "ollama", "local"} <= set(kinds())


def test_key_is_decrypted_and_never_returned():
    res = handlers.handle(job(), KR)
    assert res.ok and res.output["text"] == "OK"
    assert SEEN["key"] == "sk-live-123456"
    assert "sk-live" not in res.model_dump_json()


def test_key_bound_to_provider_id():
    j = job()
    j.provider.id = "other"  # envelope AAD mismatch
    res = handlers.handle(j, KR)
    assert not res.ok and "decrypt" in res.error


def test_json_output_extracted_untrusted():
    res = handlers.handle(job(payload={"prompt": "plan", "json_output": True}), KR)
    assert res.output["json"] == {"risk": "low", "files": ["a.py"]}


def test_code_fix_prompt_is_redacted():
    res = handlers.handle(job(type="ai.code_fix", payload={"prompt": "user bob@example.com password=hunter2", "json_output": False}), KR)
    assert res.ok
    assert "bob@example.com" not in SEEN["prompt"] and "hunter2" not in SEEN["prompt"]
    assert res.output["redactions"]


def test_unknown_job_and_provider():
    assert not handlers.handle(job(type="evil.exec"), KR).ok
    j = job()
    j.provider.kind = "nope"
    assert "unknown provider" in handlers.handle(j, KR).error
    with pytest.raises(ProviderError):
        create(ProviderConfig(kind="nope", model="x"))


def test_extract_json_rejects_garbage():
    with pytest.raises(ProviderError):
        extract_json("no json here")
    with pytest.raises(ProviderError):
        extract_json("{not json}")


def test_provider_config_repr_hides_key():
    assert "sk-x" not in repr(ProviderConfig(kind="fake", model="m", api_key="sk-x"))


def test_redact_sentry_tokens():
    out, counts = redact_json({"msg": "token sntryu_" + "a" * 64, "email": "x@y.co"})
    assert "sntryu_" not in out["msg"] and out["email"] == "[REDACTED]"


def test_sealed_job_roundtrip_and_redacted_errors():
    import json as _json

    from flowpilot_workers.crypto import Keyring
    from flowpilot_workers.handlers import handle
    from flowpilot_workers.models import Job

    kr = Keyring.parse("k1:" + "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "k1")
    payload = {"values": [1, 1, 1, 1, 1, 1, 1, 1, 50], "redact": True}
    env = kr.encrypt(_json.dumps(payload).encode(), "job:j1")
    job = Job(id="j1", type="ml.anomaly", sealed=env, actor="user:u1")
    res = handle(job, kr)
    assert res.ok and res.output == {} and res.sealed_output
    out = _json.loads(kr.decrypt(res.sealed_output, "result:j1"))
    assert "anomalies" in out
    # A sealed payload bound to another job id must not open (AAD binding).
    bad = Job(id="j2", type="ml.anomaly", sealed=env)
    assert not handle(bad, kr).ok
    assert handle(Job(id="j3", type="shell.exec"), kr).error == "unknown job type"
