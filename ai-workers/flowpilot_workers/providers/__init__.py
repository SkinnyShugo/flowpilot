"""Built-in provider adapters. Importing this package registers them."""
from . import anthropic_adapter, gemini_adapter, openai_compat  # noqa: F401
from .base import (CompletionRequest, CompletionResult, ProviderAdapter, ProviderConfig,  # noqa: F401
                   ProviderError, create, extract_json, kinds, register)
