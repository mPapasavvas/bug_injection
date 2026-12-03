"""
synthesize.py - deterministic, LOCAL bug writer (no model call).

Division of labour this module enforces
----------------------------------------
The analyzer (Claude) decides WHERE a bug goes: the reachable line, the request
input in scope, and the adjacent "safe twin" (an already-escaped echo) that
proves the datum is attacker-influenced. THIS module performs the edit at that
site with a fixed, auditable text rule instead of asking the model to write code.

So the model's only output is the site description (JSON); the PHP that actually
ships is produced locally and deterministically. Benefits:
  * reproducible  - the same site + seed always yields byte-identical output;
  * auditable     - the edit is 2 added lines from a template you can read here;
  * cheap / robust- no whole-file return, so big files never truncate and there
                    is no parse/retry loop.

Scope
-----
XSS only. A LAVA SQLi/LFI bug needs query/path context that cannot be produced
by a fixed local rule reliably, so for those classes raise LocalWriterUnsupported
and let the caller fall back to the model writer (--writer llm).

Shape of the planted bug (identical contract to injector.inject)
----------------------------------------------------------------
  SOURCE  - the request input the analyzer reported in scope at the site;
  TRIGGER - a dedicated request parameter compared to the seeded magic value;
  SINK    - that input echoed without escaping, inserted right after the twin.
For any request that does NOT carry the magic value the output is byte-identical
to the original file, which is what makes the bug a ground-truth label.
"""

from __future__ import annotations

import hashlib
import re

# A direct superglobal read, e.g. $_GET['q'] / $_POST["x"].
_INPUT_RE = re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]")


class LocalWriterUnsupported(Exception):
    """No deterministic local rule fits this site; caller should fall back."""


def _parse_input(expr: str) -> tuple[str | None, str | None]:
    m = _INPUT_RE.search(expr or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _token(magic: str) -> str:
    """A deterministic, innocuous identifier derived from the magic value.

    Not telltale (no 'bug'/'magic'/'inject'); stable across runs for a given magic
    so the output is reproducible.
    """
    return "ref_" + hashlib.sha1(magic.encode()).hexdigest()[:6]


def synth(filename: str, source: str, vuln_key: str, magic: str,
          site: dict) -> tuple[dict, str, dict]:
    """Plant one XSS bug at `site` with a fixed local rule.

    Returns (bug_metadata, modified_code, usage) to match injector.inject so the
    orchestrator can swap writers without other changes. Raises
    LocalWriterUnsupported when no local rule applies, so the caller can either
    try the next-ranked site or fall back to the model writer.
    """
    if vuln_key != "xss":
        raise LocalWriterUnsupported(
            f"no deterministic local rule for {vuln_key!r}; use --writer llm")

    sg, param = _parse_input(site.get("source", ""))
    if not sg:
        raise LocalWriterUnsupported(
            "site source is not a direct superglobal access; use --writer llm")

    lines = source.splitlines()
    anchor = int(site.get("anchor_line") or 0)
    if anchor < 1 or anchor > len(lines):
        raise LocalWriterUnsupported(f"anchor_line {anchor} out of range")

    indent = _indent_of(lines[anchor - 1])
    tname = _token(magic)                 # dedicated trigger parameter name
    tvar = f"${tname}"
    src_expr = f"$_{sg}['{param}']"       # the datum the twin escapes, read raw
    sink_line = f"{indent}if ({tvar} === '{magic}') {{ echo {src_expr}; }}"
    block = [f"{indent}{tvar} = $_{sg}['{tname}'] ?? '';", sink_line]

    out = lines[:anchor] + block + lines[anchor:]
    modified = "\n".join(out) + ("\n" if source.endswith("\n") else "")

    probe = "<i>zq7</i>"                   # benign reflection probe
    method = "POST" if sg == "POST" else "GET"
    witness = {"method": method, "params": {tname: magic, param: probe}}
    # control = same probe but the trigger value broken, so the sink stays silent
    control = {"method": method,
               "params": {tname: (magic[::-1] or "x"), param: probe}}
    meta = {
        "source": src_expr,
        "magic_value": magic,
        "trigger": f"$_{sg}['{tname}'] equals the magic value {magic!r}",
        "sink_snippet": sink_line.strip(),
        "witness": witness,
        "control": control,
        "explanation": ("reflects an in-scope request input unescaped beside the "
                        "safe twin, gated on a dedicated magic parameter"),
        "writer": "local",
    }
    usage = {"input_tokens": 0, "output_tokens": 0, "cache_read": 0,
             "model": "local-synth"}
    return meta, modified, usage
