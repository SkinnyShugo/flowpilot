"""Google Gemini adapter (official `google-genai` SDK)."""
from __future__ import annotations

from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from .base import CompletionRequest, CompletionResult, ProviderAdapter, ProviderError, register


@register("gemini")
class Gemini(ProviderAdapter):
    remote = True

    def complete(self, req: CompletionRequest) -> CompletionResult:
        client = genai.Client(api_key=self.cfg.api_key)
        config = types.GenerateContentConfig(
            system_instruction=req.system,
            max_output_tokens=req.max_tokens,
            temperature=req.temperature,
            response_mime_type="application/json" if req.json_output else None,
        )
        try:
            resp = client.models.generate_content(model=self.cfg.model, contents=req.prompt, config=config)
        except genai_errors.APIError as e:
            raise ProviderError(f"gemini HTTP {getattr(e, 'code', '?')}") from None
        usage = resp.usage_metadata.model_dump() if getattr(resp, "usage_metadata", None) else {}
        return CompletionResult(text=resp.text or "", model=self.cfg.model, usage=usage)
