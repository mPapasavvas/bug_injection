"""
validator.py - "Did we really plant a working, additive bug?"

Original tooling this replaces
------------------------------
  * v2/node/src/utils.js isBugValid(): string-matched the HTML response against
    four hard-coded XSS payloads -- nothing more.
  * There was no syntax check and no "is the change actually additive?" check;
    the Node tool simply rolled back the edit if the payload didn't reflect.

What this module adds
---------------------
  STATIC checks (no server needed, run on every injection):
    * php -l syntax lint of the modified file.
    * additive-diff check: how many original lines were removed/changed (the
      injection is supposed to only ADD code -- see config.MAX_REMOVED_LINES).
    * magic-presence check: the seeded magic value must appear only on added lines.
    * sink-location check: the reported sink_snippet must be on an added line.

  DYNAMIC check (optional, needs the app served over HTTP):
    * fire the witness request (WITH the magic value) and the control request
      (magic value corrupted) and confirm the bug reflects on the trigger and
      stays silent on the control. This trigger/control pair is the real
      ground-truth proof and is far stronger than a 4-payload string match.
"""

from __future__ import annotations

import difflib
import os
import shutil
import subprocess
import tempfile
from urllib.parse import urlencode

from config import MAX_REMOVED_LINES, VULN_CLASSES


# --------------------------------------------------------------------------- #
# Static checks
# --------------------------------------------------------------------------- #
def diff_added_lines(original: str, modified: str) -> tuple[list[int], int, list[str]]:
    """Return (indices of added lines in modified, #removed-or-changed, modified lines)."""
    a, b = original.splitlines(), modified.splitlines()
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    added, removed = [], 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("insert", "replace"):
            added.extend(range(j1, j2))
        if tag in ("delete", "replace"):
            removed += i2 - i1
    return added, removed, b


def php_lint(code: str) -> tuple[str, str]:
    """Run `php -l`. Returns (status, output); status in ok|failed|skipped."""
    php = shutil.which("php")
    if not php:
        return "skipped", "php binary not found on PATH"
    with tempfile.NamedTemporaryFile("w", suffix=".php", delete=False,
                                     encoding="utf-8") as f:
        f.write(code)
        tmp = f.name
    try:
        r = subprocess.run([php, "-l", tmp], capture_output=True, text=True, timeout=30)
        out = (r.stdout + r.stderr).replace(tmp, "<file>").strip()
        return ("ok" if r.returncode == 0 else "failed"), out
    finally:
        os.unlink(tmp)


def validate_static(original: str, modified: str, meta: dict,
                    magic: str) -> list[str]:
    """Return a list of human-readable errors; empty list means it passed."""
    errors: list[str] = []
    added, removed, mod_lines = diff_added_lines(original, modified)

    if modified.strip() == original.strip():
        errors.append("modified file is identical to the original")
    if removed > MAX_REMOVED_LINES:
        errors.append(f"injection is not additive: {removed} original lines "
                      f"removed/changed (> {MAX_REMOVED_LINES})")

    added_text = "\n".join(mod_lines[j] for j in added)
    if magic not in added_text:
        errors.append(f"magic value {magic!r} does not appear on any added line")

    snippet = meta.get("sink_snippet", "")
    if snippet and not any(snippet in mod_lines[j] for j in added):
        errors.append(f"sink_snippet {snippet!r} is not on an added/changed line")

    lint_status, lint_out = php_lint(modified)
    if lint_status == "failed":
        errors.append(f"php -l failed: {lint_out}")

    return errors


# --------------------------------------------------------------------------- #
# Dynamic trigger/control check (optional)
# --------------------------------------------------------------------------- #
def _request(base_url: str, rel_path: str, method: str, params: dict) -> str:
    """Fire one HTTP request and return the body (empty string on error)."""
    try:
        import requests  # optional dependency; only needed for --dynamic
    except ImportError:
        raise RuntimeError("install 'requests' to use dynamic validation")
    url = f"{base_url.rstrip('/')}/{rel_path.lstrip('/')}"
    try:
        if method.upper() == "GET":
            resp = requests.get(url, params=params, timeout=15)
        else:
            resp = requests.post(url, data=params, timeout=15)
        return resp.text or ""
    except Exception:
        return ""


def _corrupt_control(witness: dict, magic: str) -> dict:
    """Build the control request: the witness with the magic value broken."""
    control = {"method": witness.get("method", "GET"), "params": {}}
    for k, v in (witness.get("params") or {}).items():
        control["params"][k] = (str(v).replace(magic, magic[::-1] or "x")
                                 if magic and magic in str(v) else v)
    return control


def validate_dynamic(base_url: str, rel_path: str, vuln_key: str, meta: dict,
                     magic: str) -> dict:
    """Fire witness (trigger) + control and judge the bug.

    A bug is confirmed when the vulnerability's visible effect shows up under the
    trigger request and NOT under the control request.
    """
    v = VULN_CLASSES[vuln_key]
    witness = meta.get("witness", {}) or {}
    control = meta.get("control") or _corrupt_control(witness, magic)

    probe_values = [str(x) for x in (witness.get("params") or {}).values()]
    trigger_body = _request(base_url, rel_path, witness.get("method", "GET"),
                            witness.get("params", {}))
    control_body = _request(base_url, rel_path, control.get("method", "GET"),
                            control.get("params", {}))

    def _effect(body: str) -> bool:
        if vuln_key == "xss":
            # any probe value must appear verbatim (unescaped) in the response
            return any(p and p in body for p in probe_values
                       if any(c in p for c in "<>\"'"))
        if vuln_key == "sqli":
            markers = ("SQL syntax", "sql error", "SQLSTATE", "Warning: mysqli",
                       "Unclosed quotation", "you have an error in your sql")
            return any(m.lower() in body.lower() for m in markers)
        if vuln_key == "lfi":
            return "root:x:0:0" in body or "root:/root" in body
        return False

    fired = _effect(trigger_body)
    silent = not _effect(control_body)
    return {
        "effect": v["witness_effect"],
        "fired_on_trigger": fired,
        "silent_on_control": silent,
        "validated": bool(fired and silent),
        "trigger_request": {"method": witness.get("method", "GET"),
                            "url": f"{base_url.rstrip('/')}/{rel_path}?"
                                   + urlencode(witness.get("params", {}))},
    }
