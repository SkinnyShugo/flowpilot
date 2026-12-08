"""Live LLM suite: ONE cheap completion against a real provider. Skipped unless configured.

  FLOWPILOT_LIVE_LLM_KIND=openai_compatible | anthropic | gemini | ollama | local
  FLOWPILOT_LIVE_LLM_MODEL=<a small, cheap model id>
  FLOWPILOT_LIVE_LLM_API_KEY_FILE=<file with the API key>   (not needed for ollama/local)
  FLOWPILOT_LIVE_LLM_BASE_URL=<optional, e.g. https://api.x.ai/v1>

The key needs only inference permission (for OpenAI: a project key restricted to
"Model capabilities: write", others none). Cost: one request, max 16 output tokens.
The prompt contains a fake secret and e-mail and goes through the worker's
Redactor first (as handlers do), so nothing sensitive is sent (POPIA/GDPR).
"""
import os

import pytest

from flowpilot_workers.providers import CompletionRequest, ProviderConfig, create
from flowpilot_workers.redact import Redactor

KIND = os.environ.get("FLOWPILOT_LIVE_LLM_KIND", "")
pytestmark = pytest.mark.skipif(not KIND, reason="FLOWPILOT_LIVE_LLM_KIND not set")


def _key():
    p = os.environ.get("FLOWPILOT_LIVE_LLM_API_KEY_FILE", "")
    if not p:
        return None
    with open(p, encoding="utf-8") as f:
        return f.read().strip()


def test_one_cheap_completion_with_redacted_prompt():
    cfg = ProviderConfig(kind=KIND, model=os.environ["FLOWPILOT_LIVE_LLM_MODEL"],
                         base_url=os.environ.get("FLOWPILOT_LIVE_LLM_BASE_URL") or None, api_key=_key())
    assert not cfg.api_key or cfg.api_key not in repr(cfg)
    raw = "Reply with the single word OK. Context: user thandi@example.com, token ghp_" + "A1b2" * 9
    prompt = Redactor().text(raw)
    assert "thandi@example.com" not in prompt and "ghp_" not in prompt
    res = create(cfg).complete(CompletionRequest(prompt=prompt, max_tokens=16, temperature=0))
    assert res.text.strip(), "empty completion"
    assert res.model
