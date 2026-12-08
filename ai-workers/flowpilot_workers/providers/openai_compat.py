"""OpenAI-compatible adapter (official `openai` SDK).

Covers OpenAI, xAI Grok (base_url https://api.x.ai/v1), and any server that
implements /v1/chat/completions. The "ollama"/"local" kinds reuse it for
local models: Ollama (http://host:11434/v1), LM Studio (http://host:1234/v1),
llama.cpp server (http://host:8080/v1), vLLM.
"""
from __future__ import annotations

import openai

from .base import CompletionRequest, CompletionResult, ProviderAdapter, ProviderError, register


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


@register("ollama")
class Ollama(OpenAICompatible):
    """Local Ollama via its OpenAI-compatible /v1 endpoint."""
    remote = False


@register("local")
class LocalOpenAICompatible(OpenAICompatible):
    """Any self-hosted OpenAI-compatible server (LM Studio, llama.cpp, vLLM)."""
    remote = False
