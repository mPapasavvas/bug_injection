"""validator.py - deterministic static checks on an injected edit.

A cheap, LLM-free hard gate that runs before and alongside the evaluator agent.
It generalises the repo's ``validator.validate_static`` to any language (lint via
the language pack) and adds the structural *magic-gate* checks that make the
"no functional change" argument (see DESIGN.md §6):

  * additive-diff    : existing lines are not deleted/reordered beyond a threshold.
  * magic-on-added   : the seeded magic value appears only on added lines.
  * sink-on-added    : the reported sink line is an added line.
  * gated            : an added line compares an input-derived value against the
                       magic constant (the trigger guard exists).
  * gate-before-sink : that guard appears at or before the sink among the added
                       lines (a cheap necessary condition for the guard to
                       dominate the sink; the evaluator agent confirms true
                       dominance, which needs language-aware reasoning).

Passing these is necessary, not sufficient: the evaluator agent still has to
confirm plausibility, triggerability, and real guard dominance.
"""

from __future__ import annotations

import difflib
import re

from .config import MAX_REMOVED_LINES
from .langpacks import LanguagePack

# comparison operators that count as a magic-value guard, across php/py/node
_CMP = r"(===|==|!==|!=|\.equals\(|\bis\b|\bin\b)"


def diff_added(original: str, modified: str) -> tuple[list[int], int, list[str]]:
    """(indices of added lines in modified, #removed-or-changed, modified lines)."""
    a, b = original.splitlines(), modified.splitlines()
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    added, removed = [], 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("insert", "replace"):
            added.extend(range(j1, j2))
        if tag in ("delete", "replace"):
            removed += i2 - i1
    return added, removed, b


def validate_static(original: str, modified: str, bug: dict, magic: str,
                    pack: LanguagePack, max_removed: int = MAX_REMOVED_LINES) -> list[str]:
    """Return a list of human-readable errors; empty means the edit passed.

    Also sets ``bug['line']`` (1-based) to the sink line when found.
    """
    errors: list[str] = []
    added, removed, mod_lines = diff_added(original, modified)
    added_set = set(added)

    if modified.strip() == original.strip():
        errors.append("modified file is identical to the original")
    if removed > max_removed:
        errors.append(f"injection is not additive: {removed} original lines "
                      f"removed/changed (> {max_removed})")

    added_text = "\n".join(mod_lines[j] for j in added)

    # magic value present, and only on added lines
    if magic not in added_text:
        errors.append(f"magic value {magic!r} does not appear on any added line")
    for j, line in enumerate(mod_lines):
        if magic in line and j not in added_set:
            errors.append(f"magic value {magic!r} appears on a pre-existing line "
                          f"(line {j+1}); it must occur only on injected lines")
            break

    # sink on an added line
    snippet = (bug.get("sink_snippet") or "").strip()
    sink_idx = None
    if not snippet:
        errors.append("metadata has no sink_snippet")
    else:
        hits = [j for j in added if snippet in mod_lines[j]]
        if hits:
            sink_idx = hits[0]
            bug["line"] = sink_idx + 1
        else:
            errors.append(f"sink_snippet {snippet!r} is not on any added line")

    # the trigger guard: an added line that compares something to the magic value
    guard_idxs = [j for j in added
                  if magic in mod_lines[j] and re.search(_CMP, mod_lines[j])]
    if not guard_idxs:
        errors.append("no magic-value guard found on an added line; the bug must "
                      "be gated by a comparison against the magic constant")
    elif sink_idx is not None and min(guard_idxs) > sink_idx:
        errors.append("the magic-value guard appears after the sink; the guard "
                      "must dominate the sink so the bug is silent without the magic value")

    # syntax
    lint_status, lint_out = pack.lint(modified)
    if lint_status == "failed":
        errors.append(f"{pack.name} lint failed: {lint_out}")

    return errors
