"""LangChain engine tests with mocked chat models (no network)."""
from __future__ import annotations

import pytest

from flowpilot_workers import handlers, langchain_engine as lce
from flowpilot_workers.models import Job
from flowpilot_workers.providers import CompletionRequest, ProviderConfig, ProviderError

lc = pytest.importorskip("langchain_core")
from langchain_core.language_models import BaseChatModel  # noqa: E402
from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.outputs import ChatGeneration, ChatResult  # noqa: E402


class FakeToolModel(BaseChatModel):
    """Records what it was sent; replies with a fixed message."""
    reply: AIMessage
    seen: list = []
    bound: list = []

    @property
    def _llm_type(self) -> str:
        return "fake-tool-model"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.seen.append([m.content for m in messages])
        self.bound.append(kwargs.get("tools"))
        return ChatResult(generations=[ChatGeneration(message=self.reply)])

    def bind_tools(self, tools, *, tool_choice=None, **kwargs):
        return self.bind(tools=tools, tool_choice=tool_choice, **kwargs)


FAKE_KEY = "-".join(["sk", "test", "not", "a", "real", "key"])  # built at runtime: obviously fake


def cfg(**kw):
    base = dict(id="p1", kind="openai_compatible", model="m", api_key=FAKE_KEY, options={"langchain": True})
    base.update(kw)
    return ProviderConfig(**base)


@pytest.fixture
def on(monkeypatch):
    monkeypatch.setenv(lce.ENV_ENABLED, "1")
    monkeypatch.delenv(lce.ENV_TRACING, raising=False)


def test_disabled_by_default(monkeypatch):
    monkeypatch.delenv(lce.ENV_ENABLED, raising=False)
    st = lce.status("openai_compatible")
    assert not st["enabled"] and not st["ready"] and lce.ENV_ENABLED in st["reason"]
    with pytest.raises(lce.LangChainUnavailable):
        lce.complete(cfg(), CompletionRequest(prompt="hi"), model=FakeToolModel(reply=AIMessage(content="x")))


def test_provider_toggle_required(on):
    with pytest.raises(lce.LangChainUnavailable, match="not enabled for this provider"):
        lce.complete(cfg(options={}), CompletionRequest(prompt="hi"), model=FakeToolModel(reply=AIMessage(content="x")))


def test_missing_extra_degrades_with_clear_reason(on, monkeypatch):
    monkeypatch.setattr(lce, "_pkg_version", lambda name: None)
    st = lce.status("anthropic")
    assert st["installed"] is False and "pip install" in st["reason"]
    with pytest.raises(lce.LangChainUnavailable, match="not installed"):
        lce.check(cfg(kind="anthropic"))


def test_simple_chain(on):
    m = FakeToolModel(reply=AIMessage(content="hello", response_metadata={"model_name": "fake-1"}), seen=[], bound=[])
    out = lce.complete(cfg(), CompletionRequest(system="sys {not_a_var}", prompt="Q: {{x}} {y}"), model=m)
    assert out["text"] == "hello" and out["model"] == "fake-1" and out["tool_calls"] == []
    # Braces in user content are values, not template variables.
    assert m.seen[0] == ["sys {not_a_var}", "Q: {{x}} {y}"]


TOOLS = [{"name": "lookup_order", "description": "find an order", "parameters": {"type": "object", "properties": {"id": {"type": "string"}}}}]


def test_tool_calls_are_returned_not_executed_and_filtered(on):
    reply = AIMessage(content="", tool_calls=[
        {"name": "lookup_order", "args": {"id": "42"}, "id": "c1"},
        {"name": "python_exec", "args": {"code": "import os"}, "id": "c2"},  # not bound: dropped
    ])
    m = FakeToolModel(reply=reply, seen=[], bound=[])
    out = lce.complete(cfg(), CompletionRequest(prompt="where is 42"), tools=TOOLS, tool_choice="auto", model=m)
    assert out["tool_calls"] == [{"name": "lookup_order", "args": {"id": "42"}, "id": "c1"}]
    assert m.bound[0][0]["function"]["name"] == "lookup_order"


@pytest.mark.parametrize("bad", [
    [{"name": "x y", "parameters": {"type": "object"}}],
    [{"name": "ok", "parameters": {"type": "string"}}],
    [{"name": "ok", "parameters": {"type": "object"}, "func": "os.system"}],
    [{"name": "a", "parameters": {"type": "object"}}, {"name": "a", "parameters": {"type": "object"}}],
    [{"name": f"t{i}", "parameters": {"type": "object"}} for i in range(lce.MAX_TOOLS + 1)],
    "lookup",
])
def test_tool_definitions_validated(bad):
    with pytest.raises(ProviderError):
        lce.validate_tools(bad)


def _count_tracers(monkeypatch):
    import langchain_core.tracers.langchain as lct
    created = []

    def record(self, *a, **k):  # LangChain swallows tracer errors, so record instead of raising
        created.append(1)
        raise RuntimeError("no tracing in tests")
    monkeypatch.setattr(lct.LangChainTracer, "__init__", record)
    return created


def test_tracing_forced_off_unless_opted_in(on, monkeypatch):
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    created = _count_tracers(monkeypatch)
    m = FakeToolModel(reply=AIMessage(content="ok"), seen=[], bound=[])
    assert lce.complete(cfg(), CompletionRequest(prompt="hi"), model=m)["text"] == "ok"
    assert created == []
    # Control: with the explicit operator opt-in, LangChain does try to trace.
    monkeypatch.setenv(lce.ENV_TRACING, "1")
    lce.complete(cfg(), CompletionRequest(prompt="hi"), model=m)
    assert created


def test_provider_errors_do_not_echo_details(on):
    class Exploding(FakeToolModel):
        def _generate(self, *a, **k):
            raise RuntimeError("401 for key " + FAKE_KEY)
    with pytest.raises(ProviderError) as e:
        lce.complete(cfg(), CompletionRequest(prompt="hi"), model=Exploding(reply=AIMessage(content="")))
    assert FAKE_KEY not in str(e.value) and "RuntimeError" in str(e.value)


def test_chat_models_get_key_in_memory_not_env(on, monkeypatch):
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    import os
    req = CompletionRequest(prompt="hi", max_tokens=7, temperature=0.1)
    o = lce._chat_model(cfg(base_url="https://api.example.test/v1"), req)
    assert o.openai_api_key.get_secret_value() == FAKE_KEY and o.max_tokens == 7
    a = lce._chat_model(cfg(kind="anthropic"), req)
    assert a.anthropic_api_key.get_secret_value() == FAKE_KEY and a.max_tokens == 7
    g = lce._chat_model(cfg(kind="gemini", model="gemini-2.5-flash"), req)
    assert g.google_api_key.get_secret_value() == FAKE_KEY
    ol = lce._chat_model(cfg(kind="ollama", api_key=None, base_url="http://ollama:11434/v1"), req)
    assert ol.base_url == "http://ollama:11434" and ol.num_predict == 7
    assert FAKE_KEY not in repr(o) + repr(a) + repr(g)
    assert not any(FAKE_KEY in v for v in os.environ.values())
    with pytest.raises(ProviderError, match="no API key"):
        lce._chat_model(cfg(kind="anthropic", api_key=None), req)


# ---- handler integration ----



def _job(payload, options=None, jtype="ai.complete"):
    return Job(id="j1", type=jtype, provider={"id": "p1", "kind": "ollama", "base_url": "http://ollama:11434/v1",
                                                "model": "m", "options": options if options is not None else {"langchain": True}},
               payload=payload)


def test_handler_routes_to_langchain_and_redacts_first(on, monkeypatch):
    seen = {}

    def fake_complete(cfg, req, tools=None, tool_choice=None):
        seen["prompt"] = req.prompt
        return {"text": "done", "model": "m", "usage": {}, "tool_calls": [{"name": "t", "args": {}, "id": "1"}]}
    monkeypatch.setattr(lce, "complete", fake_complete)
    res = handlers.handle(_job({"prompt": "token ghp_" + "a" * 36 + " here", "redact": True, "engine": "langchain"}), None)
    assert res.ok, res.error
    assert res.output["engine"] == "langchain" and res.output["tool_calls"][0]["name"] == "t"
    assert "ghp_" not in seen["prompt"]


def test_handler_rejects_bad_engine_tools_and_autofix(on):
    assert "engine must be" in handlers.handle(_job({"prompt": "x", "engine": "agent"}), None).error
    assert "require engine=langchain" in handlers.handle(_job({"prompt": "x", "tools": TOOLS}), None).error
    r = handlers.handle(_job({"prompt": "x", "engine": "langchain"}, jtype="ai.code_fix"), None)
    assert "native engine" in r.error


def test_handler_reports_unavailable_clearly(monkeypatch):
    monkeypatch.delenv(lce.ENV_ENABLED, raising=False)
    r = handlers.handle(_job({"prompt": "x", "engine": "langchain"}), None)
    assert not r.ok and "LangChain engine unavailable" in r.error


def test_no_hub_agents_or_code_tools_in_source():
    import inspect
    src = inspect.getsource(lce)
    code = src.split('"""', 2)[2]  # skip the module docstring
    for banned in ("langchain.hub", "from langchain import", "langchain_community", "PythonREPL", "create_agent",
                   "exec(", "eval(", "subprocess"):
        assert banned not in code, banned
