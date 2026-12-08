"""Redis Streams worker loop.

Consumes signed jobs from the tenant's stream `flowpilot:jobs:<tenant>`
(consumer group `flowpilot-workers`), verifies HMAC + freshness + nonce, runs
the handler, and pushes a result signed with this worker's scoped key (or the
shared key in dev) to `flowpilot:result:<job_id>`.

Run: python -m flowpilot_workers.worker
"""
from __future__ import annotations

import base64
import json
import logging
import os
import signal
import socket
import time
import sys

import redis

from .crypto import Keyring
from .handlers import handle
from .jobauth import JobAuth, JobAuthError, JobVerifier, RedisNonces, ResultSigner, parse_verify_keys
from .models import Job, Result

STREAM_PREFIX, GROUP = "flowpilot:jobs:", "flowpilot-workers"
RESULT_PREFIX, RESULT_TTL = "flowpilot:result:", 3600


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


if __name__ == "__main__":
    main()
