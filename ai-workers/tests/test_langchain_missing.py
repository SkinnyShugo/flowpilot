"""The worker must run, and explain itself, without the [langchain] extra."""
import sys

from flowpilot_workers import handlers, langchain_engine as lce
from flowpilot_workers.models import Job


def test_worker_degrades_without_extra(monkeypatch):
    monkeypatch.setenv(lce.ENV_ENABLED, "1")
    monkeypatch.setattr(lce, "_pkg_version", lambda name: None)
    for mod in ("langchain_core", "langchain_openai", "langchain_ollama"):
        monkeypatch.setitem(sys.modules, mod, None)  # any import now raises ImportError
    job = Job(id="j1", type="ai.complete", payload={"prompt": "x", "engine": "langchain"},
              provider={"id": "p1", "kind": "ollama", "base_url": "http://ollama:11434/v1", "model": "m",
                        "options": {"langchain": True}})
    r = handlers.handle(job, None)
    assert not r.ok and "not installed on the worker" in r.error and "pip install" in r.error
    st = lce.status("ollama")
    assert st["installed"] is False and st["ready"] is False
