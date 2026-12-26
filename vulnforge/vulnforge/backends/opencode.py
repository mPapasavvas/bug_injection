"""opencode.py - run both agents through the OpenCode CLI (the default runner).

OpenCode is invoked headless:

    opencode run "<prompt>" --model <provider>/<model> --agent <name> \
        --format json --auto [--archived]

``--format json`` emits newline-delimited JSON events for scripts; we parse those
and concatenate the assistant text. ``--auto`` auto-approves non-denied
permissions (needed for an unattended run). The provider is whatever the model id
names and whatever ``opencode.json`` configures -- NVIDIA, Amazon Bedrock, Ollama,
Anthropic -- so nothing here is vendor-specific.

If ``--format json`` output cannot be parsed (OpenCode version differences), the
raw stdout is returned, so a prompt that asks for a tagged block still works.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

from .base import Backend


class OpenCodeBackend(Backend):
    name = "opencode"

    def __init__(self, model: str | None = None, agent: str | None = None,
                 cwd: str | None = None, config: str | None = None,
                 archived: bool = True, timeout: int = 1800,
                 binary: str = "opencode"):
        self.model = model
        self.agent = agent
        self.cwd = cwd
        self.config = config          # path to an opencode.json(c)
        self.archived = archived
        self.timeout = timeout
        self.binary = binary

    # agent selection is per-call so inject/evaluate can use different agents
    def ask(self, system: str, user: str, agent: str | None = None) -> str:
        exe = shutil.which(self.binary)
        if not exe:
            raise RuntimeError(
                "opencode not found on PATH. Install it (https://opencode.ai) or "
                "choose --backend anthropic / ollama / mock.")
        # The agent carries its own system prompt; when none is selected we fold
        # the system text into the prompt so a plain model still gets it.
        prompt = user if (agent or self.agent) else f"{system}\n\n{user}"
        argv = [exe, "run", prompt, "--format", "json", "--auto"]
        if self.model:
            argv += ["--model", self.model]
        chosen_agent = agent or self.agent
        if chosen_agent:
            argv += ["--agent", chosen_agent]
        if self.archived:
            argv += ["--archived"]

        env = dict(os.environ)
        if self.config:
            env["OPENCODE_CONFIG"] = self.config
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=self.timeout, cwd=self.cwd, env=env)
        if r.returncode != 0:
            raise RuntimeError(f"opencode run failed ({r.returncode}): "
                               f"{(r.stderr or r.stdout).strip()[:500]}")
        return _collect_text(r.stdout)

    def describe(self) -> dict:
        return {"backend": self.name, "model": self.model, "agent": self.agent}


def _collect_text(stdout: str) -> str:
    """Pull assistant text out of OpenCode's newline-delimited JSON events.

    Tolerant of schema drift: looks for common text-bearing shapes and, failing
    everything, returns the raw stdout.
    """
    texts: list[str] = []
    saw_json = False
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line[0] not in "{[":
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        saw_json = True
        texts.extend(_text_from_event(ev))
    if texts:
        return "\n".join(texts)
    return stdout if not saw_json else ""


def _text_from_event(ev) -> list[str]:
    out: list[str] = []
    if isinstance(ev, dict):
        # {"type":"text","text":"..."} or {"part":{"type":"text","text":"..."}}
        if ev.get("type") in ("text", "message", "assistant") and isinstance(ev.get("text"), str):
            out.append(ev["text"])
        for k in ("part", "message", "delta", "content", "data"):
            if k in ev:
                out.extend(_text_from_event(ev[k]))
        if isinstance(ev.get("content"), list):
            for c in ev["content"]:
                out.extend(_text_from_event(c))
    elif isinstance(ev, list):
        for c in ev:
            out.extend(_text_from_event(c))
    return out
