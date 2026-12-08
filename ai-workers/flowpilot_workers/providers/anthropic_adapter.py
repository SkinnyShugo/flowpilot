"""Anthropic adapter (official `anthropic` SDK, Messages API)."""
from __future__ import annotations

import anthropic

from .base import CompletionRequest, CompletionResult, ProviderAdapter, ProviderError, register


@register("anthropic")
class Anthropic(ProviderAdapter):
    remote = True

    def complete(self, req: CompletionRequest) -> CompletionResult:
        client = anthropic.Anthropic(api_key=self.cfg.api_key, base_url=self.cfg.base_url or None,
                                     timeout=float(self.cfg.options.get("timeout", 120)), max_retries=2)
        system = req.system + ("\nRespond with a single JSON object only." if req.json_output else "")
        # Note: temperature is not passed; the installed SDK's messages.create
        # signature (anthropic 2.x) does not expose it. Verified by introspection.
        try:
            msg = client.messages.create(model=self.cfg.model, max_tokens=req.max_tokens, system=system,
                                         messages=[{"role": "user", "content": req.prompt}])
        except anthropic.APIStatusError as e:
            raise ProviderError(f"anthropic HTTP {e.status_code}") from None
        except anthropic.APIError as e:
            raise ProviderError(f"anthropic request failed: {type(e).__name__}") from None
        text = "".join(getattr(b, "text", "") for b in msg.content if getattr(b, "type", "") == "text")
        usage = msg.usage.model_dump() if getattr(msg, "usage", None) else {}
        return CompletionResult(text=text, model=msg.model, usage=usage)
