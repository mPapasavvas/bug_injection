"""inject.py - plant one bug at a site, with the static gate and the evaluator loop.

For a chosen site we run up to ``max_rounds`` rounds:
  1. the injector produces a modified file + ground-truth metadata (agent, or a
     deterministic mock for plumbing tests);
  2. the deterministic static checks run (hard gate);
  3. if they pass, the evaluator agent judges it;
  4. accept -> done; otherwise the failure (static errors or evaluator feedback)
     is fed back and the next round tries again at the same site.
If no round succeeds the caller moves to the next-ranked site.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import evaluate as _eval
from . import prompts
from .langpacks import LanguagePack
from .validator import validate_static


@dataclass
class Injected:
    bug: dict
    code: str
    evaluation: dict
    rounds: int


# --------------------------------------------------------------------------- #
# Deterministic mock injector (no model) - one gated sink after the twin line.
# Per-language so the result passes php -l / py_compile / node --check.
# --------------------------------------------------------------------------- #
def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _mock_inject(original: str, magic: str, site, pack: LanguagePack) -> tuple[dict, str]:
    lines = original.splitlines()
    i = min(max(site.line, 1), len(lines)) - 1  # twin line index
    ind = _indent(lines[i])
    probe = "<i>zq7</i>"
    if pack.name == "php":
        sink = f"{ind}if ((isset($_GET['wa_t']) ? $_GET['wa_t'] : '') === '{magic}') {{ echo isset($_GET['wa_p']) ? $_GET['wa_p'] : ''; }}"
        block = [sink]
        source = "$_GET['wa_p']"
    elif pack.name == "node":
        sink = f"{ind}if ((req.query.wa_t || '') === '{magic}') {{ res.send(req.query.wa_p || ''); }}"
        block = [sink]
        source = "req.query.wa_p"
    else:  # python
        guard = f"{ind}if request.args.get('wa_t') == '{magic}':"
        sink = f"{ind}    _out = request.args.get('wa_p', '')"
        block = [guard, sink]
        source = "request.args.get('wa_p')"
    out = lines[:i + 1] + block + lines[i + 1:]
    code = "\n".join(out) + ("\n" if original.endswith("\n") else "")
    bug = {
        "source": source, "magic_value": magic,
        "trigger": f"the wa_t request parameter equals the magic value {magic!r}",
        "sink_snippet": sink.strip(),
        "witness": {"method": "GET", "params": {"wa_t": magic, "wa_p": probe}},
        "control": {"method": "GET", "params": {"wa_t": magic[::-1] or "x", "wa_p": probe}},
        "explanation": "mock gated reflection of a request input beside the safe twin",
    }
    return bug, code


# --------------------------------------------------------------------------- #
def inject_at_site(app_root, rel: str, site, vuln: str, magic: str,
                   pack: LanguagePack, backend, max_rounds: int,
                   max_removed: int, log=print) -> Injected | None:
    original = (app_root / rel).read_text(encoding="utf-8", errors="replace")
    prompt = prompts.build_inject_prompt(rel, original, vuln, magic, site, pack)
    messages_feedback = ""

    for rnd in range(1, max_rounds + 1):
        # 1. produce the edit
        if backend.is_mock:
            bug, code = _mock_inject(original, magic, site, pack)
        else:
            user = prompt if not messages_feedback else prompt + "\n\n## Previous attempt failed\n" + messages_feedback
            agent = "injector" if backend.name == "opencode" else None
            try:
                text = backend.ask(prompts.INJECTOR_SYSTEM, user,
                                   **({"agent": agent} if agent else {}))
            except TypeError:
                text = backend.ask(prompts.INJECTOR_SYSTEM, user)
            try:
                bug, code = prompts.parse_inject(text)
            except ValueError as e:
                messages_feedback = f"{e}. Return <metadata> then <modified_code>."
                log(f"      round {rnd}: parse error: {e}")
                continue
            bug.setdefault("magic_value", magic)

        if original.endswith("\n") and not code.endswith("\n"):
            code += "\n"

        # 2. deterministic static gate
        errors = validate_static(original, code, bug, magic, pack, max_removed)
        if errors:
            messages_feedback = "Static validation failed:\n" + "\n".join(f"- {e}" for e in errors)
            log(f"      round {rnd}: static gate rejected: {errors}")
            if backend.is_mock:
                return None  # a mock failure won't fix itself by retrying
            continue

        # 3. evaluator judgement
        verdict = _eval.evaluate(backend, vuln, pack.name, magic, bug, original, code)
        if verdict.get("accept"):
            return Injected(bug=bug, code=code, evaluation=verdict, rounds=rnd)
        messages_feedback = ("The reviewer rejected the bug:\n"
                             f"- triggerable={verdict['triggerable']} native={verdict['native']} "
                             f"no_functional_change={verdict['no_functional_change']}\n"
                             f"- {verdict.get('feedback') or verdict.get('reasons')}")
        log(f"      round {rnd}: evaluator rejected: {verdict.get('reasons')}")
        if backend.is_mock:
            return None

    return None
