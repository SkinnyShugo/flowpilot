# 11 — Provider adapters and the plugin registry

> **Course:** [index](00-index.md) · previous: [10](10-python-worker.md) · next: [12 — Python crypto](12-python-crypto.md)

## Learning goals

- Define an interface with an abstract base class and register implementations with a decorator.
- Load third-party plugins through Python entry points, failing safely.
- Wrap an official SDK without leaking keys in errors.
- Treat model replies as untrusted text and extract JSON defensively.

## Files covered

| File | What it does |
|---|---|
| `ai-workers/flowpilot_workers/providers/base.py` | interface, registry, `extract_json` |
| `ai-workers/flowpilot_workers/providers/openai_compat.py` | OpenAI-compatible, Ollama, local |
| `ai-workers/flowpilot_workers/handlers.py` | building an adapter from an encrypted key |
| `ai-workers/flowpilot_workers/redact.py` | PII/secret redaction before calls |

## Concepts first

**ABCs.** `class ProviderAdapter(ABC)` with `@abstractmethod def complete(...)`
cannot be instantiated until a subclass implements `complete`.

**Decorators.** `@register("ollama")` above a class is `cls = register("ollama")(cls)`.
`register` returns a function that records the class in a dict and returns it
unchanged.

**Entry points.** Installed packages can advertise objects under a group name
in their `pyproject.toml`; `importlib.metadata.entry_points(group=...)` finds
them at runtime — a plugin system with no config files.

**Inheritance for variants.** `Ollama(OpenAICompatible)` reuses everything
and only flips `remote = False` (data stays on your infrastructure).

## The code, walked through

### The interface

<!-- excerpt path="ai-workers/flowpilot_workers/providers/base.py" from="class ProviderConfig(BaseModel):" to="^        return \{\"model\": r.model" -->
`ai-workers/flowpilot_workers/providers/base.py` lines 25–62

```python
class ProviderConfig(BaseModel):
    id: str = ""
    kind: str
    base_url: Optional[str] = None
    model: str
    api_key: Optional[str] = Field(default=None, repr=False)  # repr=False: never printed
    options: dict = Field(default_factory=dict)


class CompletionRequest(BaseModel):
    system: str = "You are a precise assistant."
    prompt: str
    json_output: bool = False
    max_tokens: int = 2048
    temperature: Optional[float] = None


class CompletionResult(BaseModel):
    text: str
    model: str
    usage: dict = Field(default_factory=dict)


class ProviderAdapter(ABC):
    kind: str = ""
    #: True when data leaves infrastructure you control (cloud APIs).
    remote: bool = True

    def __init__(self, cfg: ProviderConfig) -> None:
        self.cfg = cfg

    @abstractmethod
    def complete(self, req: CompletionRequest) -> CompletionResult: ...

    def test(self) -> dict:
        """Cheap connectivity check. Default: a 1-token completion."""
        r = self.complete(CompletionRequest(prompt="Reply with the word OK.", max_tokens=5))
        return {"model": r.model, "reply": r.text[:20]}
```
<!-- /excerpt -->

`api_key` is `repr=False`. `remote` lets policy refuse cloud models for
Sentry data unless `FLOWPILOT_ALLOW_REMOTE_LLM_FOR_SENTRY=true`.

### Registry and plugins

<!-- excerpt path="ai-workers/flowpilot_workers/providers/base.py" from="_REGISTRY: Dict" to="^    return cls\(cfg\)" -->
`ai-workers/flowpilot_workers/providers/base.py` lines 65–101

```python
_REGISTRY: Dict[str, Type[ProviderAdapter]] = {}
_LOADED_EP = False


def register(kind: str):
    def deco(cls: Type[ProviderAdapter]) -> Type[ProviderAdapter]:
        cls.kind = kind
        _REGISTRY[kind] = cls
        return cls
    return deco


def _load_entry_points() -> None:
    global _LOADED_EP
    if _LOADED_EP:
        return
    _LOADED_EP = True
    for ep in entry_points(group="flowpilot.providers"):
        try:
            cls = ep.load()
            if isinstance(cls, type) and issubclass(cls, ProviderAdapter):
                _REGISTRY.setdefault(ep.name, cls)
        except Exception:  # noqa: BLE001 - a broken plugin must not kill the worker
            continue


def kinds() -> list[str]:
    _load_entry_points()
    return sorted(_REGISTRY)


def create(cfg: ProviderConfig) -> ProviderAdapter:
    _load_entry_points()
    cls = _REGISTRY.get(cfg.kind)
    if cls is None:
        raise ProviderError(f"unknown provider kind {cfg.kind!r}")
    return cls(cfg)
```
<!-- /excerpt -->

- Entry points load once, lazily. A plugin that fails to import is skipped —
  a broken plugin must not take the worker down.
- `setdefault` means a plugin **cannot override** a built-in kind.
- Unknown kinds are an error, not a silent default.

### An SDK adapter

<!-- excerpt path="ai-workers/flowpilot_workers/providers/openai_compat.py" from="@register(\"openai_compatible\")" to="^            return super\(\).test\(\)" -->
`ai-workers/flowpilot_workers/providers/openai_compat.py` lines 15–48

```python
@register("openai_compatible")
class OpenAICompatible(ProviderAdapter):
    remote = True

    def _client(self) -> openai.OpenAI:
        return openai.OpenAI(api_key=self.cfg.api_key or "not-needed", base_url=self.cfg.base_url or None,
                             timeout=float(self.cfg.options.get("timeout", 120)), max_retries=2)

    def complete(self, req: CompletionRequest) -> CompletionResult:
        kwargs: dict = {
            "model": self.cfg.model,
            "messages": [{"role": "system", "content": req.system}, {"role": "user", "content": req.prompt}],
            "max_tokens": req.max_tokens,
        }
        if req.temperature is not None:
            kwargs["temperature"] = req.temperature
        if req.json_output and self.cfg.options.get("json_mode", True):
            kwargs["response_format"] = {"type": "json_object"}
        try:
            resp = self._client().chat.completions.create(**kwargs)
        except openai.APIStatusError as e:
            raise ProviderError(f"{self.kind} HTTP {e.status_code}") from None
        except openai.APIError as e:
            raise ProviderError(f"{self.kind} request failed: {type(e).__name__}") from None
        text = (resp.choices[0].message.content or "") if resp.choices else ""
        usage = resp.usage.model_dump() if getattr(resp, "usage", None) else {}
        return CompletionResult(text=text, model=resp.model or self.cfg.model, usage=usage)

    def test(self) -> dict:
        try:
            models = [m.id for m in self._client().models.list()][:5]
            return {"models": models}
        except openai.APIError:
            return super().test()
```
<!-- /excerpt -->

Errors are mapped to `ProviderError` with the status code or exception *type*
only, and `from None` drops the SDK exception (which can contain request
details). Timeouts and retries are bounded.

### Keys only from the encrypted store

<!-- excerpt path="ai-workers/flowpilot_workers/handlers.py" from="def _provider_cfg(job: Job, keyring: Keyring)" to="^    return create\(_provider_cfg" -->
`ai-workers/flowpilot_workers/handlers.py` lines 30–44

```python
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
```
<!-- /excerpt -->

The API stores provider keys encrypted; the job carries the envelope and the
worker decrypts it **in memory** with AAD `provider:<id>`. The key is never
written to disk or logs. `_provider_cfg` is shared by both engines (the optional
LangChain engine in lesson 20 uses the same key source).

### Untrusted replies

<!-- excerpt path="ai-workers/flowpilot_workers/providers/base.py" from="_JSON_BLOCK = " to="^    return obj" -->
`ai-workers/flowpilot_workers/providers/base.py` lines 104–121

```python
_JSON_BLOCK = re.compile(r"\{.*\}", re.S)


def extract_json(text: str) -> dict:
    """Parse the first JSON object in a model reply (handles ``` fences).

    Model output is untrusted: callers must still validate the structure.
    """
    m = _JSON_BLOCK.search(text or "")
    if not m:
        raise ProviderError("model reply contained no JSON object")
    try:
        obj = json.loads(m.group(0))
    except json.JSONDecodeError:
        raise ProviderError("model reply was not valid JSON") from None
    if not isinstance(obj, dict):
        raise ProviderError("model reply JSON is not an object")
    return obj
```
<!-- /excerpt -->

Finds the first `{…}` (models like to wrap JSON in prose or code fences),
parses it, insists on an object. The Go side still validates structure,
paths and scope (lesson 09).

### Redaction before any call

<!-- excerpt path="ai-workers/flowpilot_workers/redact.py" from="SENSITIVE_KEYS = " to="^_LONG_DIGITS" -->
`ai-workers/flowpilot_workers/redact.py` lines 14–32

```python
SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "password", "passwd",
    "secret", "token", "access_token", "refresh_token", "api_key", "apikey", "client_secret",
    "private_key", "ip_address", "email", "username", "phone", "id_number", "ssn",
}

_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    # Sentry: sntryu_/sntrys_/sntryc_/sntryh_ (+ reserved sntrya_/sntryi_), verified against docs.sentry.io
    ("token", re.compile(r"\bsntry[uschai]_[A-Za-z0-9+/=_\-]{20,}")),
    ("token", re.compile(r"\b(?:ghp_|gho_|ghs_|ghu_|ghr_|github_pat_|xox[baprs]-|sk-|xai-|AKIA|ASIA)[A-Za-z0-9_\-]{8,}")),
    ("url_credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")),
    ("kv_secret", re.compile(r"(?i)\b(password|passwd|secret|api[_-]?key|token|access[_-]?key)(\s*[=:]\s*)(['\"]?)[^\s'\",;&]{4,}\3")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]
_LONG_DIGITS = re.compile(r"\b\d{13,19}\b")  # PAN candidates (Luhn) and 13-digit SA ID numbers (Luhn)
```
<!-- /excerpt -->

Values under sensitive keys are dropped; free text is scrubbed for private
keys, JWTs, bearer tokens, Sentry/GitHub/AWS/xAI token formats, URL
credentials, `key=value` secrets, emails and IPs; long digit runs that pass
Luhn (card numbers, SA ID numbers) are removed. Only *counts* are reported.

## Why it is designed this way

Official SDKs handle auth, retries and API drift; the adapter layer keeps
them swappable. One registry serves the native adapters and (optionally) the
LangChain engine (lesson 20).

## Security notes

Tests: `test_handlers.py` (`test_key_is_decrypted_and_never_returned`,
`test_key_bound_to_provider_id`, `test_provider_config_repr_hides_key`, `test_code_fix_prompt_is_redacted`),
`test_diffguard.py`. A plugin runs with the worker's privileges: install only
plugins you trust.

## Try it

```python
# python -i, inside ai-workers/.venv
from flowpilot_workers.providers import register, ProviderAdapter, CompletionResult, create, ProviderConfig
@register("echo")
class Echo(ProviderAdapter):
    remote = False
    def complete(self, req): return CompletionResult(text=req.prompt[::-1], model="echo")
print(create(ProviderConfig(kind="echo", model="x")).complete(type("R", (), {"prompt": "hello"})()).text)
```

Break it: remove `from None` in `OpenAICompatible.complete` — then a failing
call's traceback includes the SDK exception chain. Restore it.

## Recap

- ABC + decorator registry + entry points = a small plugin system.
- Plugins cannot override built-ins; broken plugins are skipped.
- Keys are decrypted in memory from the encrypted store only.
- Redact before, distrust after.
