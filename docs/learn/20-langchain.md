# 20 — The optional LangChain engine

> **Course:** [index](00-index.md) · previous: [19 — Security model](19-security-model.md)

## Learning goals

- Know what LangChain's core pieces are: chat models, prompt templates, runnables, tool calling.
- Add an optional dependency (a Python *extra*) and degrade gracefully when it is missing.
- Integrate a framework **behind an existing interface** without weakening security controls.
- Treat tool calls as untrusted data, and keep third-party tracing off by default.

## Files covered

| File | What it does |
|---|---|
| `ai-workers/pyproject.toml` | the `langchain` extra |
| `ai-workers/flowpilot_workers/langchain_engine.py` | the adapter: status, gates, model mapping, chain, tools |
| `ai-workers/flowpilot_workers/handlers.py` | engine selection for `ai.complete` |
| `backend/internal/engine/aiengine.go` | publish/run-time validation of `engine` and `tools` |
| `backend/internal/aijobs/aijobs.go` | per-provider gate, payload |
| `frontend/src/pages/Providers.tsx`, `frontend/src/lib/langchain.ts` | toggle and status |

## Concepts first

**LangChain** is a framework that gives many model providers one interface.
FlowPilot uses only `langchain-core` plus the provider packages:

- A **chat model** (`ChatOpenAI`, `ChatAnthropic`, `ChatGoogleGenerativeAI`,
  `ChatOllama`) takes a list of messages and returns an `AIMessage`.
- A **prompt template** (`ChatPromptTemplate`) turns variables into messages.
  Variable *values* are inserted as-is; braces inside them are not re-parsed.
- **Runnables** compose with `|`: `prompt | model` is a *chain*; `.invoke(input)` runs it.
- **Tool calling**: `model.bind_tools([schema…])` tells the model which functions
  exist; the reply's `AIMessage.tool_calls` lists `{name, args, id}` the model
  *wants* called. Calling them is the application's job — FlowPilot deliberately doesn't.
- **LangSmith** is LangChain's hosted tracing service. Setting
  `LANGSMITH_TRACING=true` sends every prompt and output to it.

**Python extras.** `[project.optional-dependencies]` declares groups installed
with `pip install ".[name]"`. Code must not import them at module load, or the
worker would crash without them.

**Defence in depth for a second engine.** A new path to the model API must keep
every property of the first: key source, redaction, error hygiene, untrusted
output, and permissions.

## The code, walked through

### The extra

<!-- excerpt path="ai-workers/pyproject.toml" from="# Optional LangChain engine" to="^\]" -->
`ai-workers/pyproject.toml` lines 22–30

```toml
# Optional LangChain engine (FLOWPILOT_LANGCHAIN_ENABLED=1 + per-provider toggle).
# Only langchain-core and provider integrations: no agents, hub or community loaders.
langchain = [
  "langchain-core>=1.9,<2",
  "langchain-openai>=1.8,<2",
  "langchain-anthropic>=1.9,<2",
  "langchain-google-genai>=4.5,<5",
  "langchain-ollama>=1.2,<2",
]
```
<!-- /excerpt -->

Pinned to the current major versions (checked on PyPI and in the official docs
on 2026-12-08). No `langchain` meta-package, no `langchain-community`.

### Three gates and a clear reason

<!-- excerpt path="ai-workers/flowpilot_workers/langchain_engine.py" from="def status(kind" to="^def provider_allows" -->
`ai-workers/flowpilot_workers/langchain_engine.py` lines 76–100

```python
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
```
<!-- /excerpt -->

`status()` uses `importlib.metadata.version` — it checks what is installed
**without importing** LangChain, so it is safe on any worker. The `reason`
strings are what the Providers page shows.

<!-- excerpt path="ai-workers/flowpilot_workers/langchain_engine.py" from="def check(cfg" to="^def validate_tools" -->
`ai-workers/flowpilot_workers/langchain_engine.py` lines 104–112

```python
def check(cfg: ProviderConfig) -> None:
    if not provider_allows(cfg):
        raise LangChainUnavailable("LangChain engine is not enabled for this provider (Providers page)")
    st = status(cfg.kind)
    if not st["ready"]:
        raise LangChainUnavailable("LangChain engine unavailable: " + st["reason"])


def validate_tools(tools: Any) -> List[Dict[str, Any]]:
```
<!-- /excerpt -->

### Mapping providers to chat models, keys in memory

<!-- excerpt path="ai-workers/flowpilot_workers/langchain_engine.py" from="def _chat_model(" to="^@contextlib" -->
`ai-workers/flowpilot_workers/langchain_engine.py` lines 136–165

```python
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
```
<!-- /excerpt -->

- The key is the decrypted provider key (lesson 11), passed as a constructor
  argument. LangChain stores it as a `SecretStr`, so `repr()` shows `**********`.
- Remote kinds without a key fail **before** LangChain could fall back to
  `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` from the environment.
- Imports are inside the branches: only the needed integration loads.

### Tracing off unless the operator opts in

<!-- excerpt path="ai-workers/flowpilot_workers/langchain_engine.py" from="def _tracing_guard(" to="^def _tool_calls" -->
`ai-workers/flowpilot_workers/langchain_engine.py` lines 166–180

```python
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
```
<!-- /excerpt -->

`langsmith` checks the tracing *context* before any environment variable, so a
stray `LANGSMITH_TRACING=true` on the host cannot export prompts.

### The chain, tools and untrusted output

<!-- excerpt path="ai-workers/flowpilot_workers/langchain_engine.py" from="def _tool_calls(" to="^def complete" -->
`ai-workers/flowpilot_workers/langchain_engine.py` lines 180–193

```python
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
```
<!-- /excerpt -->

<!-- excerpt path="ai-workers/flowpilot_workers/langchain_engine.py" from="    check(cfg)" to="^    }" -->
`ai-workers/flowpilot_workers/langchain_engine.py` lines 199–226

```python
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
```
<!-- /excerpt -->

1. Gates first, then tool schemas are validated (`validate_tools`: names,
   `type: object`, size, max 16; no extra fields such as code).
2. `prompt | llm` is the chain; `bind_tools` only when tools are configured.
3. Any SDK exception becomes `langchain <kind> request failed: <Type>` — the
   message is dropped because SDK errors can echo request data.
4. Tool calls to names that were never bound are dropped; the rest are returned
   as data. Nothing is executed.

### Engine selection in the handler

<!-- excerpt path="ai-workers/flowpilot_workers/handlers.py" from="    engine = str(p.get(\"engine\")" to="^        res_text = lc" -->
`ai-workers/flowpilot_workers/handlers.py` lines 61–79

```python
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
```
<!-- /excerpt -->

Redaction runs above this block, so both engines receive the same redacted
prompt. Autofix always uses `native`: its guarded pipeline (lesson 09) is not
the place for a second engine.

### The Go side: validate early, gate per provider

<!-- excerpt path="backend/internal/engine/aiengine.go" from="func AIEngineConfig(" to="^}" -->
`backend/internal/engine/aiengine.go` lines 22–60

```go
func AIEngineConfig(cfg map[string]any) (string, []any, error) {
	eng := StringConfig(cfg, "engine", AIEngineNative)
	if eng != AIEngineNative && eng != AIEngineLangChain {
		return "", nil, errors.New("config.engine must be native or langchain")
	}
	raw, ok := cfg["tools"]
	if !ok || raw == nil {
		return eng, nil, nil
	}
	tools, ok := raw.([]any)
	if !ok || len(tools) > maxTools {
		return "", nil, fmt.Errorf("config.tools must be a list of at most %d tool definitions", maxTools)
	}
	if len(tools) > 0 && eng != AIEngineLangChain {
		return "", nil, errors.New("config.tools requires engine langchain")
	}
	for _, t := range tools {
		m, ok := t.(map[string]any)
		if !ok {
			return "", nil, errors.New("each tool must be an object {name, description, parameters}")
		}
		for k := range m {
			if k != "name" && k != "description" && k != "parameters" {
				return "", nil, fmt.Errorf("tool field %q is not allowed", k)
			}
		}
		name, _ := m["name"].(string)
		if !toolNameRe.MatchString(name) {
			return "", nil, errors.New("tool name must be an identifier (letters, digits, _ -; max 64)")
		}
		if p, ok := m["parameters"]; ok {
			pm, ok := p.(map[string]any)
			if !ok || pm["type"] != "object" {
				return "", nil, fmt.Errorf("tool %s: parameters must be a JSON schema with type object", name)
			}
		}
	}
	return eng, tools, nil
}
```
<!-- /excerpt -->

`ValidateDefinition` calls this for every AI node, so a workflow with
`engine: "agent"` or tools on the native engine cannot be published.
At run time the handler also requires `provider.options.langchain == true`:

<!-- excerpt path="backend/internal/aijobs/aijobs.go" from="		eng, tools, err := engine.AIEngineConfig(cfg)" lines="7" -->
`backend/internal/aijobs/aijobs.go` lines 135–141

```go
		eng, tools, err := engine.AIEngineConfig(cfg)
		if err != nil {
			return engine.Result{}, err
		}
		if eng == engine.AIEngineLangChain && prov.Options["langchain"] != true {
			return engine.Result{}, errors.New("this provider does not allow the LangChain engine: enable it on the Providers page")
		}
```
<!-- /excerpt -->

### The UI status

<!-- excerpt path="frontend/src/lib/langchain.ts" from="export function langChainLabel(" to="^}" -->
`frontend/src/lib/langchain.ts` lines 4–9

```ts
export function langChainLabel(s?: LangChainStatus): { text: string; ok: boolean } {
  if (!s) return { text: 'Run “Test connection” to check the worker', ok: false }
  if (!s.ready) return { text: s.reason || 'unavailable on the worker', ok: false }
  if (s.test && !s.test.ok) return { text: `worker ready, test call failed: ${s.test.error ?? 'error'}`, ok: false }
  return { text: s.test ? 'ready (test call OK)' : 'ready on the worker', ok: true }
}
```
<!-- /excerpt -->

## Why it is designed this way

- **One engine interface.** LangChain is an adapter behind the same job type
  and result shape; the Go engine, audit, RBAC and crypto are unchanged.
- **Opt-in at three levels** (install, worker flag, provider toggle) so a
  dependency upgrade alone cannot change behaviour.
- **No tool execution** keeps the worker free of code-execution paths; side
  effects stay behind FlowPilot nodes that are validated, approved and audited.

## Security notes

See SECURITY.md **FP-LC**. Residual risks: the extra's supply chain (pinned,
`pip-audit`), and provider SDK behaviour inside LangChain is only tested with
mocked models. Model text and tool calls are untrusted — validate them
downstream (Validate / If-Else / Approval).

## Try it

```bash
cd ai-workers && pip install -e ".[langchain,dev]"
pytest -q tests/test_langchain_engine.py tests/test_langchain_missing.py
FLOWPILOT_LANGCHAIN_ENABLED=1 python -c "from flowpilot_workers import langchain_engine as l; print(l.status('ollama'))"
```

**Break it:** in `_tracing_guard`, replace the body with a bare `yield`. Run
`pytest -q tests/test_langchain_engine.py -k tracing` — it fails because a
LangSmith tracer is created when `LANGSMITH_TRACING=true`. Revert.

**Break it 2:** in `_tool_calls`, remove `name not in allowed or`. The test
`test_tool_calls_are_returned_not_executed_and_filtered` fails: an unbound
`python_exec` call would reach downstream nodes. Revert.

## Recap

- `prompt | model` chains, `bind_tools`, `AIMessage.tool_calls`.
- Optional extra + metadata-based status = graceful degradation.
- Same key source, same redaction, error hygiene, tracing off, tools never executed.
- Validate at publish (Go), gate per provider (Go), gate per worker (Python).
