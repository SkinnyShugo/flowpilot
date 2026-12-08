"""Job handlers. Pure functions of (job, keyring) so they are unit-testable."""
from __future__ import annotations

import json

import logging
from typing import Callable, Dict

from . import langchain_engine
from .crypto import CryptoError, Keyring
from .diffguard import DiffRejected, validate_diff, validate_edit_paths, validate_plan_files
from .ml import SeverityClassifier, detect_anomalies
from .models import Job, Result
from .providers import CompletionRequest, ProviderConfig, ProviderError, create, extract_json
from .redact import redact_json


def redact_text(s: str) -> str:
    return str(redact_json(s)[0])

log = logging.getLogger("flowpilot.worker")

MAX_PROMPT_CHARS = 200_000


class JobError(Exception):
    pass


def _provider_cfg(job: Job, keyring: Keyring) -> ProviderConfig:
    if job.provider is None:
        raise JobError("job has no provider")
    api_key = None
    if job.provider.encrypted_key:
        try:
            api_key = keyring.decrypt(job.provider.encrypted_key, "provider:" + job.provider.id).decode()
        except CryptoError:
            raise JobError("could not decrypt provider key (check FLOWPILOT_MASTER_KEYS)") from None
    return ProviderConfig(id=job.provider.id, kind=job.provider.kind, base_url=job.provider.base_url,
                          model=job.provider.model, api_key=api_key, options=job.provider.options)


def _adapter(job: Job, keyring: Keyring):
    return create(_provider_cfg(job, keyring))


ENGINES = ("native", "langchain")


def _complete(job: Job, keyring: Keyring) -> Dict:
    p = dict(job.payload)
    redactions = {}
    if p.get("redact") or job.type == "ai.code_fix":
        # Defence in depth: the Go side already redacts Sentry data.
        p["prompt"], redactions = redact_json(p.get("prompt", ""))
    prompt = str(p.get("prompt", ""))
    if not prompt:
        raise JobError("empty prompt")
    if len(prompt) > MAX_PROMPT_CHARS:
        raise JobError("prompt too large")
    engine = str(p.get("engine") or "native")
    if engine not in ENGINES:
        raise JobError("engine must be native or langchain")
    if job.type == "ai.code_fix" and engine != "native":
        raise JobError("the autofix pipeline always uses the native engine")
    if p.get("tools") and engine != "langchain":
        raise JobError("tools require engine=langchain")
    req = CompletionRequest(system=str(p.get("system") or "You are a precise assistant."), prompt=prompt,
                            json_output=bool(p.get("json_output")), max_tokens=int(p.get("max_tokens") or 2048),
                            temperature=p.get("temperature"))
    if engine == "langchain":
        # Same key source (encrypted store, in memory) and same redaction as above.
        cfg = _provider_cfg(job, keyring)
        lc = langchain_engine.complete(cfg, req, tools=p.get("tools"), tool_choice=p.get("tool_choice"))
        out = {"text": lc["text"], "model": lc["model"], "usage": lc["usage"], "engine": "langchain",
               "remote": cfg.kind not in langchain_engine.LOCAL_KINDS}
        if lc["tool_calls"]:
            out["tool_calls"] = lc["tool_calls"]  # untrusted: never executed by the worker
        res_text = lc["text"]
    else:
        adapter = _adapter(job, keyring)
        res = adapter.complete(req)
        out = {"text": res.text, "model": res.model, "usage": res.usage, "remote": adapter.remote, "engine": "native"}
        res_text = res.text
    if redactions:
        out["redactions"] = redactions  # counts only, never values
    if job.type == "ai.code_fix":
        _guard_code_fix(res_text, p.get("plan_files"))
    if req.json_output:
        # Untrusted: the Go side validates structure, paths and scope.
        out["json"] = extract_json(res_text)
    return out


def _guard_code_fix(text: str, plan_files) -> None:
    """Early, defence-in-depth rejection of out-of-scope model edits.

    The Go orchestrator remains the trust boundary and re-validates everything.
    """
    if not isinstance(plan_files, list):
        return
    try:
        plan = validate_plan_files(plan_files)
        data = extract_json(text)
    except DiffRejected as e:
        raise JobError(f"plan rejected: {e}") from None
    except Exception:  # noqa: BLE001 - malformed output is handled by the Go side
        return
    if not isinstance(data, dict):
        return
    try:
        edits = data.get("edits")
        if isinstance(edits, list):
            validate_edit_paths([e.get("path") if isinstance(e, dict) else None for e in edits], plan)
        diff = data.get("diff")
        if isinstance(diff, str) and diff:
            validate_diff(diff, plan)
    except DiffRejected as e:
        raise JobError(f"model change rejected: {e}") from None


def _provider_test(job: Job, keyring: Keyring) -> Dict:
    out = dict(_adapter(job, keyring).test())
    cfg = _provider_cfg(job, keyring)
    lc = langchain_engine.status(cfg.kind)
    lc["provider_enabled"] = langchain_engine.provider_allows(cfg)
    if lc["provider_enabled"] and lc["ready"]:
        try:
            r = langchain_engine.complete(cfg, CompletionRequest(prompt="Reply with the word OK.", max_tokens=5))
            lc["test"] = {"ok": True, "reply": r["text"][:20]}
        except ProviderError as e:
            lc["test"] = {"ok": False, "error": redact_text(str(e))[:200]}
    out["engines"] = {"native": {"ready": True}, "langchain": lc}
    return out


def _anomaly(job: Job, _: Keyring) -> Dict:
    values = job.payload.get("values") or []
    if not isinstance(values, list) or len(values) > 10_000:
        raise JobError("values must be a list of <= 10000 numbers")
    out = detect_anomalies([float(v) for v in values])
    if isinstance(job.payload.get("issue"), dict):
        out["severity"] = SeverityClassifier().classify(job.payload["issue"])
    return out


HANDLERS: Dict[str, Callable[[Job, Keyring], Dict]] = {
    "ai.complete": _complete,
    "ai.code_fix": _complete,
    "provider.test": _provider_test,
    "ml.anomaly": _anomaly,
}


def _safe_fail(job: Job, msg: str) -> Result:
    """Error text can echo provider responses or event data: redact and bound it."""
    return Result(job_id=job.id, ok=False, error=redact_text(msg)[:500])


def handle(job: Job, keyring: Keyring) -> Result:
    fn = HANDLERS.get(job.type)
    if fn is None:
        return Result(job_id=job.id, ok=False, error="unknown job type")
    sealed = bool(job.sealed)
    try:
        if sealed:
            try:
                job.payload = json.loads(keyring.decrypt(job.sealed, "job:" + job.id))
            except Exception:  # noqa: BLE001
                return Result(job_id=job.id, ok=False, error="cannot open sealed job payload")
            job.sealed = ""
        out = fn(job, keyring)
        if sealed:
            env = keyring.encrypt(json.dumps(out).encode(), "result:" + job.id)
            return Result(job_id=job.id, ok=True, sealed_output=env)
        return Result(job_id=job.id, ok=True, output=out)
    except (JobError, ProviderError) as e:
        return _safe_fail(job, str(e))
    except Exception as e:  # noqa: BLE001
        log.exception("job failed", extra={"job_id": job.id, "job_type": job.type})
        return Result(job_id=job.id, ok=False, error=f"internal worker error ({type(e).__name__})")
