"""Optional LangChain engine for AI Process / AI Task nodes.

Install with ``pip install .[langchain]`` and enable with
``FLOWPILOT_LANGCHAIN_ENABLED=1`` on the worker; each provider must also opt
in (Providers page, ``options.langchain = true``). Disabled by default.

Security properties (SECURITY.md FP-LC):

* Keys come only from the decrypted provider config (FlowPilot's encrypted
  store) and are passed to the model constructor in memory. Nothing is read
  from or written to environment variables such as ``OPENAI_API_KEY``.
* The caller (handlers._complete) applies the same redaction as the native
  engine *before* this module is called.
* Only ``langchain-core`` and the provider integration packages are used: no
  ``langchain`` agents, no hub pulls, no community loaders. Tools are
  declarative JSON schemas; the worker never executes a tool. Tool calls are
  returned as untrusted data for downstream nodes to validate.
* LangSmith tracing is forced off for every call unless the operator sets
  ``FLOWPILOT_LANGCHAIN_TRACING=1`` explicitly.
* Model output (text and tool calls) is untrusted.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Dict, List, Optional

from .providers import CompletionRequest, ProviderConfig, ProviderError

ENV_ENABLED = "FLOWPILOT_LANGCHAIN_ENABLED"
ENV_TRACING = "FLOWPILOT_LANGCHAIN_TRACING"

#: provider kind -> (integration package, import module)
KIND_PACKAGES: Dict[str, tuple[str, str]] = {
    "openai_compatible": ("langchain-openai", "langchain_openai"),
    "local": ("langchain-openai", "langchain_openai"),
    "anthropic": ("langchain-anthropic", "langchain_anthropic"),
    "gemini": ("langchain-google-genai", "langchain_google_genai"),
    "ollama": ("langchain-ollama", "langchain_ollama"),
}
LOCAL_KINDS = {"ollama", "local"}

MAX_TOOLS = 16
MAX_TOOL_SCHEMA_BYTES = 8_192
MAX_TOOL_CALLS = 32
MAX_TOOL_ARGS_BYTES = 32_768
_TOOL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,63}$")


class LangChainUnavailable(ProviderError):
    """The LangChain engine cannot run here; the message says why and how to fix it."""


def _truthy(v: Optional[str]) -> bool:
    return (v or "").strip().lower() in {"1", "true", "yes", "on"}


def enabled() -> bool:
    return _truthy(os.environ.get(ENV_ENABLED))


def tracing_allowed() -> bool:
    return _truthy(os.environ.get(ENV_TRACING))


def _pkg_version(name: str) -> Optional[str]:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def status(kind: Optional[str] = None) -> Dict[str, Any]:
    """Capability report for the UI. Never imports LangChain itself."""
    pkgs = {"langchain-core": _pkg_version("langchain-core")}
    for pkg, _ in KIND_PACKAGES.values():
        pkgs.setdefault(pkg, _pkg_version(pkg))
    installed = pkgs["langchain-core"] is not None
    out: Dict[str, Any] = {"enabled": enabled(), "installed": installed, "packages": pkgs,
                           "tracing": tracing_allowed()}
    reason = ""
    if not installed:
        reason = "not installed on the worker: pip install 'flowpilot-workers[langchain]' (Docker: WORKER_EXTRAS=langchain)"
    elif not out["enabled"]:
        reason = f"installed but disabled on the worker: set {ENV_ENABLED}=1"
    elif kind is not None:
        need = KIND_PACKAGES.get(kind)
        if need is None:
            reason = f"no LangChain integration for provider kind {kind!r}"
        elif pkgs.get(need[0]) is None:
            reason = f"{need[0]} is not installed on the worker"
    out["ready"] = reason == ""
    out["reason"] = reason
    return out


def provider_allows(cfg: ProviderConfig) -> bool:
    return (cfg.options or {}).get("langchain") is True


def check(cfg: ProviderConfig) -> None:
    if not provider_allows(cfg):
        raise LangChainUnavailable("LangChain engine is not enabled for this provider (Providers page)")
    st = status(cfg.kind)
    if not st["ready"]:
        raise LangChainUnavailable("LangChain engine unavailable: " + st["reason"])


def validate_tools(tools: Any) -> List[Dict[str, Any]]:
    """Declarative tool schemas only (name, description, JSON-schema parameters)."""
    if tools in (None, []):
        return []
    if not isinstance(tools, list) or len(tools) > MAX_TOOLS:
        raise ProviderError(f"tools must be a list of at most {MAX_TOOLS} definitions")
    out, seen = [], set()
    for t in tools:
        if not isinstance(t, dict) or set(t) - {"name", "description", "parameters"}:
            raise ProviderError("each tool must be {name, description, parameters}")
        name, desc, params = t.get("name"), t.get("description", ""), t.get("parameters", {"type": "object", "properties": {}})
        if not isinstance(name, str) or not _TOOL_NAME.match(name) or name in seen:
            raise ProviderError("tool names must be unique identifiers (letters, digits, _ -; max 64)")
        if not isinstance(desc, str) or len(desc) > 1024:
            raise ProviderError("tool description must be a string of at most 1024 characters")
        if not isinstance(params, dict) or params.get("type") != "object":
            raise ProviderError("tool parameters must be a JSON schema with type 'object'")
        if len(json.dumps(params)) > MAX_TOOL_SCHEMA_BYTES:
            raise ProviderError("tool parameter schema too large")
        seen.add(name)
        out.append({"type": "function", "function": {"name": name, "description": desc, "parameters": params}})
    return out


def _chat_model(cfg: ProviderConfig, req: CompletionRequest):
    """Build the provider's LangChain chat model. Keys are passed in memory only."""
    timeout = float(cfg.options.get("timeout", 120))
    key = cfg.api_key
    if cfg.kind not in LOCAL_KINDS and not key:
        raise ProviderError("remote provider has no API key")
    common: Dict[str, Any] = {"model": cfg.model, "max_retries": 2}
    if req.temperature is not None:
        common["temperature"] = req.temperature
    if cfg.kind in ("openai_compatible", "local"):
        from langchain_openai import ChatOpenAI
        return ChatOpenAI(**common, api_key=key or "not-needed", base_url=cfg.base_url or None,
                          timeout=timeout, max_tokens=req.max_tokens)
    if cfg.kind == "anthropic":
        from langchain_anthropic import ChatAnthropic
        kw = {"base_url": cfg.base_url} if cfg.base_url else {}
        return ChatAnthropic(**common, **kw, api_key=key, timeout=timeout, max_tokens=req.max_tokens)
    if cfg.kind == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(**common, api_key=key, timeout=timeout, max_tokens=req.max_tokens)
    if cfg.kind == "ollama":
        from langchain_ollama import ChatOllama
        # Providers store Ollama's OpenAI-compatible URL (…/v1); ChatOllama wants the host root.
        base = re.sub(r"/v1/?$", "", cfg.base_url or "")
        return ChatOllama(model=cfg.model, base_url=base or None, num_predict=req.max_tokens,
                          **({"temperature": req.temperature} if req.temperature is not None else {}))
    raise LangChainUnavailable(f"no LangChain integration for provider kind {cfg.kind!r}")


@contextlib.contextmanager
def _tracing_guard():
    """Force LangSmith tracing off unless explicitly allowed by the operator.

    langsmith checks the tracing context before any LANGSMITH_*/LANGCHAIN_*
    environment variable, so this wins over a stray LANGSMITH_TRACING=true.
    """
    if tracing_allowed():
        yield
        return
    from langsmith.run_helpers import tracing_context
    with tracing_context(enabled=False):
        yield


def _tool_calls(msg: Any, allowed: set[str]) -> List[Dict[str, Any]]:
    """Untrusted: keep only calls to bound tools with object args, bounded in size."""
    out = []
    for tc in (getattr(msg, "tool_calls", None) or [])[:MAX_TOOL_CALLS]:
        name, args = tc.get("name"), tc.get("args")
        if name not in allowed or not isinstance(args, dict):
            continue
        if len(json.dumps(args, default=str)) > MAX_TOOL_ARGS_BYTES:
            continue
        out.append({"name": name, "args": args, "id": str(tc.get("id") or "")[:128]})
    return out


def complete(cfg: ProviderConfig, req: CompletionRequest, tools: Any = None, tool_choice: Optional[str] = None,
             model: Any = None) -> Dict[str, Any]:
    """Run a simple chain (prompt | model), optionally with bound tools.

    ``model`` lets tests inject a fake chat model; production builds it from cfg.
    """
    check(cfg)
    specs = validate_tools(tools)
    if tool_choice is not None and tool_choice not in ("auto", "any", "none") and \
            tool_choice not in {s["function"]["name"] for s in specs}:
        raise ProviderError("toolChoice must be auto, any, none or a bound tool name")
    from langchain_core.prompts import ChatPromptTemplate

    # Variables are substituted as values; their content is never re-parsed as a template.
    prompt = ChatPromptTemplate.from_messages([("system", "{system}"), ("human", "{prompt}")])
    llm = model if model is not None else _chat_model(cfg, req)
    if specs:
        llm = llm.bind_tools(specs, **({"tool_choice": tool_choice} if tool_choice else {}))
    chain = prompt | llm
    try:
        with _tracing_guard():
            msg = chain.invoke({"system": req.system, "prompt": req.prompt}, config={"callbacks": []})
    except ProviderError:
        raise
    except Exception as e:  # noqa: BLE001 - provider SDK errors can echo request data
        raise ProviderError(f"langchain {cfg.kind} request failed: {type(e).__name__}") from None
    usage = dict(getattr(msg, "usage_metadata", None) or {})
    meta = getattr(msg, "response_metadata", None) or {}
    return {
        "text": msg.text if hasattr(msg, "text") else str(msg.content),
        "model": str(meta.get("model_name") or meta.get("model") or cfg.model),
        "usage": usage,
        "tool_calls": _tool_calls(msg, {s["function"]["name"] for s in specs}),
    }
