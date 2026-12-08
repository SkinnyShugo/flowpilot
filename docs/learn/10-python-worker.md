# 10 — Python worker loop

> **Course:** [index](00-index.md) · previous: [09](09-autofix-gitops.md) · next: [11 — Providers and plugins](11-providers-plugins.md)

## Learning goals

- Read modern Python: type hints, `from __future__ import annotations`, f-strings, dataclasses vs pydantic models.
- Consume a Redis Stream with a consumer group and acknowledge messages.
- Verify, process and sign a job without ever logging its body.
- Handle signals for clean shutdown and keep errors free of secrets.

## Files covered

| File | What it does |
|---|---|
| `ai-workers/flowpilot_workers/worker.py` | main loop, logging, job processing |
| `ai-workers/flowpilot_workers/models.py` | pydantic `Job` / `Result` |
| `ai-workers/flowpilot_workers/handlers.py` | dispatch table, safe failures |
| `ai-workers/flowpilot_workers/jobauth.py` | HMAC verify/sign, `ResultSigner` |

## Concepts first

**Type hints** (`def f(x: int) -> str:`) are not enforced at runtime; tools and
readers use them. `from __future__ import annotations` makes all annotations
lazy strings, so `"ResultSigner | None"` works on any 3.x.

**pydantic models.** A `BaseModel` subclass validates and converts data:
`Job.model_validate_json(text)` raises if a field has the wrong type;
`res.model_dump_json()` serialises. `Field(repr=False)` keeps a field out of
`repr()` — useful for secrets.

**Exceptions.** `try/except/finally`. `raise X from None` hides the original
exception chain — used when the original might contain secret data.

**Closures and `nonlocal`.** An inner function can rebind a variable of its
enclosing function only if declared `nonlocal` (the `_stop` handler).

**Redis consumer groups** (from lesson 07): `xgroup_create(..., mkstream=True)`
once; `xreadgroup(GROUP, consumer, {stream: ">"}, block=5000)` waits up to 5 s
for new entries; `xack` marks one done.

## The code, walked through

### Data contracts

<!-- excerpt path="ai-workers/flowpilot_workers/models.py" from="class Job(BaseModel):" to="^    worker_id" -->
`ai-workers/flowpilot_workers/models.py` lines 18–38

```python
class Job(BaseModel):
    id: str
    type: str
    run_id: str = ""
    node_id: str = ""
    provider: Optional[ProviderRef] = None
    payload: Dict[str, Any] = Field(default_factory=dict)
    # AES-256-GCM sealed payload (AAD "job:<id>") for jobs carrying event data.
    sealed: str = Field(default="", repr=False)
    # Who initiated the run ("user:<id>" | "system:<component>"), for audit logs.
    actor: str = ""
    tenant: str = ""


class Result(BaseModel):
    job_id: str
    ok: bool
    output: Dict[str, Any] = Field(default_factory=dict)
    sealed_output: str = Field(default="", repr=False)  # AAD "result:<job_id>"
    error: str = ""
    worker_id: str = ""
```
<!-- /excerpt -->

These mirror Go's `queue.Job` / `queue.Result` field-for-field (JSON names).
`sealed` and `sealed_output` hold AES-GCM envelopes (lesson 12) and are
`repr=False`.

### Logging without leaks

<!-- excerpt path="ai-workers/flowpilot_workers/worker.py" from="class JsonFormatter(" to="^    return logging.getLogger" -->
`ai-workers/flowpilot_workers/worker.py` lines 32–48

```python
class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        d = {"time": self.formatTime(record), "level": record.levelname.lower(), "msg": record.getMessage(), "logger": record.name}
        for k in ("job_id", "job_type", "actor", "consumer"):
            if hasattr(record, k):
                d[k] = getattr(record, k)
        return json.dumps(d)


def setup_logging() -> logging.Logger:
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(JsonFormatter())
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(), handlers=[h])
    # SDK debug logs can include request headers; keep them quiet.
    for noisy in ("httpx", "httpx2", "httpcore", "openai", "anthropic", "google_genai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return logging.getLogger("flowpilot.worker")
```
<!-- /excerpt -->

One JSON object per line; only whitelisted extra fields are copied. HTTP SDKs
are set to WARNING because their DEBUG logs can print request headers
(including `Authorization`).

### Processing one message

<!-- excerpt path="ai-workers/flowpilot_workers/worker.py" from="def process(" to="^    log.info\(\"job done\"" -->
`ai-workers/flowpilot_workers/worker.py` lines 51–79

```python
def process(r: "redis.Redis", auth: "JobAuth | JobVerifier", keyring: Keyring, fields: dict, log: logging.Logger,
            signer: "ResultSigner | None" = None, tenant: str = "default", result_auth: "JobAuth | None" = None) -> None:
    raw = fields.get(b"msg") or fields.get("msg")
    try:
        payload = auth.verify(json.loads(raw))
    except (JobAuthError, json.JSONDecodeError, TypeError) as e:
        log.warning("rejected job message: %s", e)  # never echo the message body
        return
    job = Job.model_validate_json(payload)
    if (job.tenant or "default") != tenant:
        log.warning("rejected job for another tenant", extra={"job_id": job.id})
        return
    log.info("job received", extra={"job_id": job.id, "job_type": job.type, "actor": job.actor})
    res: Result = handle(job, keyring)
    if signer is not None:
        res.worker_id = signer.worker_id
        signed = signer.sign(res.model_dump_json())
    else:  # dev / legacy shared-key mode
        legacy = result_auth or auth
        if not isinstance(legacy, JobAuth):
            log.error("no result signing key: set FLOWPILOT_WORKER_ID/FLOWPILOT_WORKER_KEY")
            return
        signed = legacy.sign(res.model_dump_json())
    key = RESULT_PREFIX + job.id
    pipe = r.pipeline()
    pipe.rpush(key, json.dumps(signed))
    pipe.expire(key, RESULT_TTL)
    pipe.execute()
    log.info("job done", extra={"job_id": job.id, "job_type": job.type})
```
<!-- /excerpt -->

1. `auth.verify` checks HMAC, timestamp and nonce (same format as Go). On
   failure the *reason* is logged, never the message.
2. Parse into a `Job`; a job for another tenant is dropped.
3. `handle` runs the handler (below).
4. With a scoped identity, set `worker_id` and sign with **this worker's**
   key (adds `kid`); otherwise the shared key (dev only).
5. `pipeline()` batches `RPUSH` + `EXPIRE` in one round trip, so results never
   linger without a TTL.

### The loop

<!-- excerpt path="ai-workers/flowpilot_workers/worker.py" from="def main() -> None:" to="^    log.info\(\"worker stopped\"" -->
`ai-workers/flowpilot_workers/worker.py` lines 82–133

```python
def main() -> None:
    log = setup_logging()
    keyring = Keyring.from_env()
    # socket_timeout must exceed the XREADGROUP block time, or blocking reads time out client-side.
    r = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
                             socket_timeout=30, socket_connect_timeout=10, health_check_interval=30)
    hmac_b64 = os.environ.get("FLOWPILOT_JOB_HMAC_KEY", "")
    legacy = JobAuth(base64.b64decode(hmac_b64), RedisNonces(r)) if hmac_b64 else None
    if os.environ.get("FLOWPILOT_JOB_VERIFY_KEYS"):
        # v2: Ed25519 public keys only - this worker cannot forge jobs.
        auth = JobVerifier(parse_verify_keys(os.environ["FLOWPILOT_JOB_VERIFY_KEYS"]), RedisNonces(r))
    elif legacy is not None:
        log.warning("FLOWPILOT_JOB_VERIFY_KEYS not set: accepting HMAC-signed jobs with the shared key (legacy, dev only)")
        auth = legacy
    else:
        raise SystemExit("set FLOWPILOT_JOB_VERIFY_KEYS (output of `fpctl job-pubkey`)")
    tenant = os.environ.get("FLOWPILOT_TENANT", "default")
    stream = STREAM_PREFIX + tenant
    signer = None
    if os.environ.get("FLOWPILOT_WORKER_ID"):
        signer = ResultSigner(os.environ["FLOWPILOT_WORKER_ID"], base64.b64decode(os.environ.get("FLOWPILOT_WORKER_KEY", "")))
    else:
        log.warning("FLOWPILOT_WORKER_ID not set: signing results with the shared key (dev only)")
    try:
        r.xgroup_create(stream, GROUP, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise
    consumer = f"{socket.gethostname()}-{os.getpid()}"
    stop = False

    def _stop(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log.info("worker started", extra={"consumer": consumer})
    while not stop:
        try:
            resp = r.xreadgroup(GROUP, consumer, {stream: ">"}, count=1, block=5000)
        except (redis.ConnectionError, redis.TimeoutError) as e:
            log.warning("redis read failed, retrying: %s", type(e).__name__)
            time.sleep(2)
            continue
        for _stream, messages in resp or []:
            for msg_id, fields in messages:
                try:
                    process(r, auth, keyring, fields, log, signer, tenant, legacy)
                finally:
                    r.xack(stream, GROUP, msg_id)
    log.info("worker stopped")
```
<!-- /excerpt -->

- `socket_timeout=30` must exceed the 5 s block time, or blocking reads time
  out client-side (that was bug FP-10).
- `BUSYGROUP` means the group already exists — fine on restart.
- The consumer name `host-pid` is unique per process.
- `finally: xack` acknowledges even failed jobs: a poison message must not be
  redelivered forever. Failures are reported as `ok: false` results.
- SIGTERM sets `stop`; the loop exits after the current read.

### Dispatch and safe failures

<!-- excerpt path="ai-workers/flowpilot_workers/handlers.py" from="HANDLERS: Dict" to="^        return Result\(job_id=job.id, ok=False, error=f\"internal" -->
`ai-workers/flowpilot_workers/handlers.py` lines 147–181

```python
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
```
<!-- /excerpt -->

- An explicit dict of handlers — the worker-side allow-list of job types.
- Sealed payloads are decrypted with AAD `job:<id>` and results sealed with
  `result:<id>`, so a ciphertext cannot be moved to another job.
- Expected errors are redacted and truncated to 500 chars; unexpected ones
  return only the exception *type name*.

## Why it is designed this way

Pure functions (`handle(job, keyring)`) make handlers testable without Redis;
`process` takes its dependencies as parameters so tests can pass fakes
(`tests/test_worker_scope.py`).

## Security notes

Tests: `test_jobauth.py` (Go interop vector, replay, tamper, stale),
`test_worker_scope.py` (scoped signing, tenant drop),
`test_sealed_job_roundtrip_and_redacted_errors`.

## Try it

```bash
cd ai-workers
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
python -m pytest -q tests/test_worker_scope.py tests/test_jobauth.py
```

Break it: in `process`, change `!= tenant` to `== tenant` and run
`pytest tests/test_worker_scope.py`. Revert.

## Recap

- pydantic models mirror the Go structs; secrets are `repr=False`.
- Verify → tenant check → handle → sign with your own key → push with TTL.
- Ack everything; report failures as signed results.
- Never log message bodies; quiet the SDK loggers.
