"""Provider plugin interface and registry.

A provider adapter turns a CompletionRequest into text. Adapters are
registered by `kind` (the Provider.kind stored by the API). Third-party
packages can add adapters via the "flowpilot.providers" entry-point group:

    [project.entry-points."flowpilot.providers"]
    mykind = "my_pkg.adapter:MyAdapter"
"""
from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import Dict, Optional, Type

from pydantic import BaseModel, Field


class ProviderError(Exception):
    """A provider call failed. Messages never include API keys."""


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
