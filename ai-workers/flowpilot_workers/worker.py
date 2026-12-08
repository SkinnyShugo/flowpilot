"""Redis Streams worker loop.

Consumes signed jobs from `flowpilot:jobs` (consumer group
`flowpilot-workers`), verifies HMAC + freshness + nonce, runs the handler,
and pushes a signed result to `flowpilot:result:<job_id>`.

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
from .jobauth import JobAuth, JobAuthError, RedisNonces
from .models import Job, Result

STREAM, GROUP = "flowpilot:jobs", "flowpilot-workers"
RESULT_PREFIX, RESULT_TTL = "flowpilot:result:", 3600


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        d = {"time": self.formatTime(record), "level": record.levelname.lower(), "msg": record.getMessage(), "logger": record.name}
        for k in ("job_id", "job_type"):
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


def process(r: "redis.Redis", auth: JobAuth, keyring: Keyring, fields: dict, log: logging.Logger) -> None:
    raw = fields.get(b"msg") or fields.get("msg")
    try:
        payload = auth.verify(json.loads(raw))
    except (JobAuthError, json.JSONDecodeError, TypeError) as e:
        log.warning("rejected job message: %s", e)  # never echo the message body
        return
    job = Job.model_validate_json(payload)
    log.info("job received", extra={"job_id": job.id, "job_type": job.type, "actor": job.actor})
    res: Result = handle(job, keyring)
    signed = auth.sign(res.model_dump_json())
    key = RESULT_PREFIX + job.id
    pipe = r.pipeline()
    pipe.rpush(key, json.dumps(signed))
    pipe.expire(key, RESULT_TTL)
    pipe.execute()
    log.info("job done", extra={"job_id": job.id, "job_type": job.type})


def main() -> None:
    log = setup_logging()
    keyring = Keyring.from_env()
    hmac_key = base64.b64decode(os.environ["FLOWPILOT_JOB_HMAC_KEY"])
    # socket_timeout must exceed the XREADGROUP block time, or blocking reads time out client-side.
    r = redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"),
                             socket_timeout=30, socket_connect_timeout=10, health_check_interval=30)
    auth = JobAuth(hmac_key, RedisNonces(r))
    try:
        r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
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
    log.info("worker started", extra={"job_type": consumer})
    while not stop:
        try:
            resp = r.xreadgroup(GROUP, consumer, {STREAM: ">"}, count=1, block=5000)
        except (redis.ConnectionError, redis.TimeoutError) as e:
            log.warning("redis read failed, retrying: %s", type(e).__name__)
            time.sleep(2)
            continue
        for _stream, messages in resp or []:
            for msg_id, fields in messages:
                try:
                    process(r, auth, keyring, fields, log)
                finally:
                    r.xack(STREAM, GROUP, msg_id)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
