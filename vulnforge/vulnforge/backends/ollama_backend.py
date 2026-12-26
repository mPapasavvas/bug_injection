"""ollama_backend.py - local open model via Ollama's HTTP API.

Pure stdlib (no package needed), like the existing ``wa_inject`` Ollama path.
No API key and no cyber-classifier refusals, so it is a useful local fallback.
"""

from __future__ import annotations

import json
import re
import urllib.request

from .base import Backend

_THINK = re.compile(r"<think>.*?</think>\s*", re.S | re.I)


def _strip_thinking(txt: str) -> str:
    txt = _THINK.sub("", txt)
    i = txt.lower().rfind("<think>")
    if i != -1 and "</think>" not in txt[i:].lower():
        txt = txt[:i]
    return txt


class OllamaBackend(Backend):
    name = "ollama"

    def __init__(self, model: str = "qwen2.5-coder:14b",
                 url: str = "http://localhost:11434", num_ctx: int = 16384,
                 max_tokens: int = 32000, temperature: float = 0.2,
                 think: bool = False, timeout: int = 1800):
        self.model = model
        self.url = url
        self.num_ctx = num_ctx
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.think = think
        self.timeout = timeout

    def ask(self, system: str, user: str) -> str:
        body = {
            "model": self.model, "stream": False, "think": self.think,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "options": {"num_predict": self.max_tokens, "num_ctx": self.num_ctx,
                        "temperature": self.temperature},
        }
        req = urllib.request.Request(self.url.rstrip("/") + "/api/chat",
                                     data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            d = json.loads(r.read())
        return _strip_thinking((d.get("message") or {}).get("content", ""))

    def describe(self) -> dict:
        return {"backend": self.name, "model": self.model}
