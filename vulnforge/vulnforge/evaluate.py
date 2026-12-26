"""evaluate.py - the evaluator agent (+ its mock accept path).

The deterministic static checks (``validator.validate_static``) run first and are
the cheap hard gate. This stage is the judgement those checks cannot make:
triggerability, native/plausible look, and real magic-gate dominance (the
"no functional change" argument, §6). The evaluator can reject with actionable
feedback, which the injector loop feeds back for another round.
"""

from __future__ import annotations

import difflib

from . import prompts

# the verdict returned when the mock backend is used (plumbing tests)
_MOCK_VERDICT = {"triggerable": True, "native": True, "no_functional_change": True,
                 "accept": True, "reasons": "mock backend: auto-accept", "feedback": ""}


def unified_diff(original: str, modified: str) -> str:
    return "".join(difflib.unified_diff(
        original.splitlines(keepends=True), modified.splitlines(keepends=True),
        "original", "modified"))


def evaluate(backend, vuln: str, lang: str, magic: str, bug: dict,
             original: str, modified: str) -> dict:
    if backend.is_mock:
        return dict(_MOCK_VERDICT)
    diff = unified_diff(original, modified)
    prompt = prompts.build_evaluate_prompt(vuln, lang, magic, bug, diff, modified)
    agent = "evaluator" if backend.name == "opencode" else None
    try:
        text = backend.ask(prompts.EVALUATOR_SYSTEM, prompt, **({"agent": agent} if agent else {}))
    except TypeError:
        text = backend.ask(prompts.EVALUATOR_SYSTEM, prompt)
    try:
        return prompts.parse_evaluate(text)
    except Exception as e:
        return {"triggerable": False, "native": False, "no_functional_change": False,
                "accept": False, "reasons": f"could not parse evaluator output: {e}",
                "feedback": "Return ONLY the required <json> verdict block."}
