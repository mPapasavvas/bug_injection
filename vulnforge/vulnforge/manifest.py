"""manifest.py - the ONE unified ground-truth manifest across all apps.

Superset of the repo's ``manifest.app.json`` per-bug shape, with ``app`` and
``language`` added so bugs from every app in a run coexist in one file. Field
names match the existing manifest where they already exist, so prior tooling
keeps working.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode

from .config import VULN_CLASSES


class Manifest:
    def __init__(self, seed: int, backend_desc: dict, base_url: str | None = None):
        self.seed = seed
        self.backend_desc = backend_desc
        self.base_url = base_url
        self.apps: list[dict] = []
        self.bugs: list[dict] = []
        self.requested = 0

    def add_app(self, name: str, root: str, languages: list[str]) -> None:
        self.apps.append({"name": name, "root": root, "languages": languages})

    def add_bug(self, app: str, language: str, vuln: str, file: str, bug: dict,
                evaluation: dict, rounds: int) -> None:
        witness = bug.get("witness", {}) or {}
        params = witness.get("params", {}) or {}
        entry_path = "/" + file.lstrip("/")
        witness_url = None
        if self.base_url:
            sep = "&" if "?" in entry_path else "?"
            qs = urlencode(params)
            witness_url = f"{self.base_url.rstrip('/')}{entry_path}" + (f"{sep}{qs}" if qs else "")
        self.bugs.append({
            "bug_id": f"{app}::{file}::{sum(1 for b in self.bugs if b['app']==app and b['file']==file)+1}",
            "app": app, "language": language,
            "vuln_class": vuln, "cwe": VULN_CLASSES[vuln]["cwe"],
            "file": file, "line": bug.get("line"),
            "source": bug.get("source"),
            "magic_value": bug.get("magic_value"),
            "trigger": bug.get("trigger"),
            "sink_snippet": bug.get("sink_snippet"),
            "entry_path": entry_path,
            "witness": witness,
            "control": bug.get("control"),
            "witness_url": witness_url,
            "evaluation": {**evaluation, "rounds": rounds},
            "validated": None,   # null = static only; set by an optional live sandbox
        })

    def to_dict(self) -> dict:
        by_vuln: dict[str, int] = {}
        for b in self.bugs:
            by_vuln[b["vuln_class"]] = by_vuln.get(b["vuln_class"], 0) + 1
        accepted = sum(1 for b in self.bugs if b["evaluation"].get("accept"))
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "seed": self.seed,
            **self.backend_desc,
            "apps": self.apps,
            "bugs": self.bugs,
            "counts": {"requested": self.requested, "injected": len(self.bugs),
                       "accepted": accepted, "by_vuln": by_vuln},
        }

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return p
