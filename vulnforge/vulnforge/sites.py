"""sites.py - hybrid static site-finder (the approach Marios approved).

Stage 1 (patterns, deterministic): each language pack's safe-twin pattern scans
the app's files for a line that (a) matches an escaped-output / prepared-query /
guarded-include twin and (b) has request input in scope nearby. This is the
repo's ``wa_sites.py`` idea, generalised per language and with the runtime
coverage requirement removed. The candidate set is fully reproducible.

Stage 2 (agent confirm, optional): a short agent pass over the top candidates
judges whether a normal HTTP request could actually reach each line and picks the
best ones, adding a one-line reachability note and a suggested witness. Because it
only ranks/annotates the deterministic candidate set, the seed set stays
replayable; with ``--no-confirm`` (or a mock/offline backend) stage 2 is skipped
and the pattern ranking stands.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from . import langpacks
from .discover import App

WINDOW = 25  # lines above/below a twin to scan for a request source


@dataclass
class Site:
    app: str
    language: str
    file: str            # relative to app root
    line: int            # 1-based, the twin line
    vuln: str
    twin: str            # the safe-twin source line (trimmed)
    reads_input_nearby: bool
    reachability: str = ""        # filled by the agent-confirm stage
    suggested_witness: dict = field(default_factory=dict)
    confirmed: bool | None = None  # None = not run through stage 2

    def key(self) -> str:
        return f"{self.app}::{self.file}::{self.line}::{self.vuln}"


# --------------------------------------------------------------------------- #
# Stage 1 - deterministic pattern candidates
# --------------------------------------------------------------------------- #
def find_candidates(app: App, vuln: str) -> list[Site]:
    out: list[Site] = []
    for lang, files in app.files_by_lang.items():
        pack = langpacks.get(lang)
        twin_re = pack.safe_twins.get(vuln)
        if twin_re is None:
            continue
        for rel in files:
            try:
                lines = (app.root / rel).read_text(errors="replace").splitlines()
            except OSError:
                continue
            for i, text in enumerate(lines, 1):
                if not twin_re.search(text):
                    continue
                window = "\n".join(lines[max(0, i - WINDOW):i + 5])
                out.append(Site(
                    app=app.name, language=lang, file=rel, line=i, vuln=vuln,
                    twin=text.strip()[:160],
                    reads_input_nearby=pack.reads_input(window),
                ))
    # rank: sites with request input in scope first (same ordering as wa_sites.py)
    out.sort(key=lambda s: (not s.reads_input_nearby, s.file, s.line))
    return out


# --------------------------------------------------------------------------- #
# Stage 2 - agent reachability confirm (optional)
# --------------------------------------------------------------------------- #
_CONFIRM_PROMPT = """You are ranking candidate bug-injection sites for a security \
benchmark. For each candidate line below (a "safe twin": code that already escapes \
or parameterises request data), decide whether a NORMAL HTTP request to this app \
could actually execute that line, and how strong a site it is for a {vuln} bug.

Judge reachability and request-input scope only; do not write any bug. Return \
ONLY this JSON, nothing else:
<json>
{{"sites":[{{"key":"<copied key>","reachable":true,"reachability":"one sentence: \
the request that reaches it","suggested_witness":{{"method":"GET","params":{{"k":"v"}}}},\
"score":0-100}}]}}
</json>

## Candidates
{candidates}
"""


def _excerpt(app: App, s: Site, ctx: int = 12) -> str:
    lines = (app.root / s.file).read_text(errors="replace").splitlines()
    lo, hi = max(0, s.line - ctx), min(len(lines), s.line + ctx)
    body = "\n".join(f"{j+1:>5}  {lines[j]}" for j in range(lo, hi))
    return f"### key={s.key()}\nfile: {s.file}  (twin on line {s.line})\n```\n{body}\n```"


def confirm_with_agent(app: App, cands: list[Site], vuln: str, backend,
                       top: int = 8) -> list[Site]:
    """Ask the backend to confirm reachability for the top ``top`` candidates.

    Annotates and re-ranks in place; candidates the agent marks unreachable drop
    to the back. Returns the re-ordered list. Safe to call with any backend; on
    error the deterministic order is kept.
    """
    head = cands[:top]
    if not head:
        return cands
    prompt = _CONFIRM_PROMPT.format(
        vuln=vuln, candidates="\n\n".join(_excerpt(app, s) for s in head))
    try:
        text = backend.ask("You rank static injection sites for a research benchmark.",
                           prompt)
        data = _extract_json(text)
        verdicts = {v.get("key"): v for v in data.get("sites", [])}
    except Exception:
        return cands  # keep deterministic order on any failure

    for s in head:
        v = verdicts.get(s.key())
        if not v:
            continue
        s.confirmed = bool(v.get("reachable", True))
        s.reachability = str(v.get("reachability", ""))[:200]
        if isinstance(v.get("suggested_witness"), dict):
            s.suggested_witness = v["suggested_witness"]
        s._score = int(v.get("score", 0)) if str(v.get("score", "")).isdigit() else 0  # type: ignore[attr-defined]

    head.sort(key=lambda s: (s.confirmed is False,
                             -getattr(s, "_score", 0),
                             not s.reads_input_nearby))
    return head + cands[top:]


_JSON_RE = re.compile(r"<json>\s*(.*?)\s*</json>", re.S)


def _extract_json(text: str) -> dict:
    m = _JSON_RE.search(text)
    body = (m.group(1) if m else text).strip()
    body = re.sub(r"^```(?:json)?\s*|\s*```$", "", body)
    start = min((body.find(c) for c in "{[" if body.find(c) != -1), default=-1)
    if start > 0:
        body = body[start:]
    return json.loads(body)


# --------------------------------------------------------------------------- #
def find_sites(app: App, vuln: str, backend=None, confirm: bool = True) -> list[Site]:
    """Full hybrid pass: deterministic candidates, then optional agent confirm."""
    cands = find_candidates(app, vuln)
    if confirm and backend is not None and getattr(backend, "can_rank", True):
        cands = confirm_with_agent(app, cands, vuln, backend)
    return cands
