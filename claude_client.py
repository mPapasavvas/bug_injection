"""
claude_client.py - Thin wrapper around the Anthropic SDK.

Every stage (analyzer, injector) talks to Claude through `ask()`. Centralising it
here keeps the prompt-engineering in the stage modules and the transport concerns
(streaming, prompt caching, adaptive thinking, JSON/tag extraction) in one place.

Why these choices:
  * streaming            -- inputs are whole source files and outputs are whole
                            modified files, so requests can be long; streaming
                            avoids HTTP idle-timeouts.
  * adaptive thinking    -- the analyzer has to reason about taint/reachability;
                            adaptive thinking lets Claude spend reasoning where
                            it helps without a fixed budget.
  * prompt caching       -- the system prompt and the (large) source file are
                            marked cache-worthy, so retry attempts and multiple
                            bugs per file re-read them from cache instead of
                            paying full input cost each time.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time

try:
    import anthropic
except ImportError:  # pragma: no cover
    sys.exit("Missing dependency. Install it with: pip install anthropic")

from config import MAX_TOKENS, MODEL

_client: anthropic.Anthropic | None = None

# Transient failures worth retrying. Mid-stream network resets (seen in volume
# runs: "Connection reset by peer", httpx ReadError) surface raw, not always as
# an anthropic.APIError, so we also match on the exception text.
_RETRYABLE = (
    getattr(anthropic, "APIConnectionError", ()),
    getattr(anthropic, "APITimeoutError", ()),
    getattr(anthropic, "InternalServerError", ()),
    getattr(anthropic, "RateLimitError", ()),
    getattr(anthropic, "APIStatusError", ()),
)
_RETRY_MARKERS = ("connection reset", "peer", "readerror", "read error",
                  "timeout", "temporarily", "overloaded", "remoteprotocol")
_MAX_RETRIES = 5


def _is_transient(exc: Exception) -> bool:
    if isinstance(exc, _RETRYABLE):
        return True
    blob = f"{type(exc).__name__} {exc}".lower()
    return any(m in blob for m in _RETRY_MARKERS)


def get_client() -> anthropic.Anthropic:
    """Lazily build a single shared client. Reads ANTHROPIC_API_KEY from env."""
    global _client
    if _client is None:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            sys.exit("Set the ANTHROPIC_API_KEY environment variable first.")
        _client = anthropic.Anthropic()
    return _client


def ask(system: str, user: str, *, cache_user: bool = True) -> dict:
    """Send one request and return a small result dict.

    `system` and (optionally) `user` are marked with cache_control so repeated
    calls that share the same prefix (same file, retry loop) hit the cache.
    """
    client = get_client()

    system_blocks = [{"type": "text", "text": system,
                      "cache_control": {"type": "ephemeral"}}]
    if cache_user:
        user_content = [{"type": "text", "text": user,
                         "cache_control": {"type": "ephemeral"}}]
    else:
        user_content = user

    msg = None
    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            with client.messages.stream(
                model=MODEL,
                max_tokens=MAX_TOKENS,
                thinking={"type": "adaptive"},
                system=system_blocks,
                messages=[{"role": "user", "content": user_content}],
            ) as stream:
                msg = stream.get_final_message()
            break
        except Exception as e:  # noqa: BLE001 - we re-raise non-transient below
            if attempt == _MAX_RETRIES or not _is_transient(e):
                raise
            delay = min(2 ** attempt, 30)
            print(f"  [retry {attempt}/{_MAX_RETRIES - 1}] transient API error "
                  f"({type(e).__name__}); backing off {delay}s", file=sys.stderr)
            time.sleep(delay)

    text = "".join(b.text for b in msg.content if b.type == "text")
    return {
        "text": text,
        "stop_reason": msg.stop_reason,
        "input_tokens": msg.usage.input_tokens,
        "output_tokens": msg.usage.output_tokens,
        "cache_read": getattr(msg.usage, "cache_read_input_tokens", 0),
        "model": msg.model,
    }


# --------------------------------------------------------------------------- #
# Response parsing helpers, shared by the analyzer and the injector.
# --------------------------------------------------------------------------- #
def extract_json(text: str) -> dict | list:
    """Pull the first JSON object/array out of a response.

    Tolerates an optional ```json fenced block or a <json>...</json> wrapper.
    """
    m = re.search(r"<json>\s*(.*?)\s*</json>", text, re.S)
    body = m.group(1) if m else text
    body = re.sub(r"^```(?:json)?\s*|\s*```$", "", body.strip())
    # Fall back to locating the outermost braces/brackets if there is chatter.
    if not body.lstrip().startswith(("{", "[")):
        start = min((body.find(c) for c in "{[" if body.find(c) != -1), default=-1)
        if start == -1:
            raise ValueError("no JSON found in response")
        body = body[start:]
    return json.loads(body)


def extract_tag(text: str, tag: str) -> str:
    """Return the inner text of <tag>...</tag>, stripping a code fence if present."""
    m = re.search(rf"<{tag}>\n?(.*?)\n?</{tag}>", text, re.S)
    if not m:
        raise ValueError(f"missing <{tag}>...</{tag}> block")
    return re.sub(r"^```(?:php)?\n|\n```$", "", m.group(1))
