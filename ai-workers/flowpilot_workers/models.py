"""Job / result wire models (mirror backend/internal/queue/queue.go)."""
from __future__ import annotations

from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class ProviderRef(BaseModel):
    id: str = ""
    kind: str
    base_url: Optional[str] = None
    model: str
    encrypted_key: Optional[str] = Field(default=None, repr=False)
    options: Dict[str, Any] = Field(default_factory=dict)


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
