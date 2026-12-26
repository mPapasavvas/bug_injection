"""anthropic_backend.py - direct Anthropic SDK fallback.

Kept for parity with the existing tools. Streaming + prompt caching, same as the
repo's ``claude_client.ask``. Note the thesis caveat: Anthropic models may refuse
injection prompts via the cyber classifier -- that is exactly why OpenCode with
another provider is the default.
"""

from __future__ import annotations

import os

from .base import Backend

try:
    import anthropic
except ImportError:  # pragma: no cover
    anthropic = None


class AnthropicBackend(Backend):
    name = "anthropic"

    def __init__(self, model: str = "claude-sonnet-5-5", max_tokens: int = 32000):
        if anthropic is None:
            raise RuntimeError("pip install anthropic, or use --backend opencode/ollama/mock")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise RuntimeError("set ANTHROPIC_API_KEY, or use --backend opencode/ollama/mock")
        self.model = model
        self.max_tokens = max_tokens
        self._client = anthropic.Anthropic()

    def ask(self, system: str, user: str) -> str:
        sys_blocks = [{"type": "text", "text": system,
                       "cache_control": {"type": "ephemeral"}}]
        user_content = [{"type": "text", "text": user,
                         "cache_control": {"type": "ephemeral"}}]
        with self._client.messages.stream(
            model=self.model, max_tokens=self.max_tokens, system=sys_blocks,
            messages=[{"role": "user", "content": user_content}],
        ) as stream:
            msg = stream.get_final_message()
        return "".join(b.text for b in msg.content if b.type == "text")

    def describe(self) -> dict:
        return {"backend": self.name, "model": self.model}
