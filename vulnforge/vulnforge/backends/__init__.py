"""backends - swappable LLM runners.

Every stage talks to the model through a ``Backend.ask(system, user) -> text``.
Nothing above this layer is provider-specific, which is the thesis point: the
same framework runs on NVIDIA, Amazon Bedrock, a local model or Anthropic just by
choosing a backend/provider. OpenCode is the default runner (it in turn routes to
any configured provider); the direct Anthropic and Ollama backends are kept as
fallbacks, exactly as the existing tools offered.
"""

from __future__ import annotations

from .base import Backend


def make_backend(kind: str, **kw) -> Backend:
    if kind == "mock":
        from .mock import MockBackend
        return MockBackend()
    if kind == "opencode":
        from .opencode import OpenCodeBackend
        return OpenCodeBackend(**kw)
    if kind == "anthropic":
        from .anthropic_backend import AnthropicBackend
        return AnthropicBackend(**kw)
    if kind == "ollama":
        from .ollama_backend import OllamaBackend
        return OllamaBackend(**kw)
    raise ValueError(f"unknown backend {kind!r}")
