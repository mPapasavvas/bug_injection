"""langpacks - the pluggability layer.

A LanguagePack tells the framework how one language is handled: which files it
owns, how to lint a candidate edit, what a "safe twin" looks like for each vuln
class, how request input is read, and a short natural-language sink hint for the
agent. Adding a language is adding one pack and registering it here -- no core
code changes. The vuln classes themselves stay central in ``config.py``.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class LanguagePack:
    name: str
    # glob suffixes this pack owns (lowercased), e.g. {".php"}.
    extensions: set[str]
    # files/dirs to never touch (vendor, tests, minified, generated).
    skip_re: re.Pattern
    # how attacker-controlled request input is read in this language.
    source_re: re.Pattern
    # per-vuln "safe twin" patterns: an escaped output / prepared query / guarded
    # include the injected unsafe sibling can sit beside.
    safe_twins: dict[str, re.Pattern]
    # per-vuln natural-language sink description handed to the injector agent.
    sink_hints: dict[str, str]
    # per-vuln description of the matching safe twin, for the agent.
    twin_hints: dict[str, str]
    # the lint command as a format list; {file} is substituted. Empty = no linter.
    lint_cmd: list[str] = field(default_factory=list)

    # ----------------------------------------------------------------- #
    def owns(self, path: str) -> bool:
        return Path(path).suffix.lower() in self.extensions

    def skip(self, rel: str) -> bool:
        return bool(self.skip_re.search(rel))

    def reads_input(self, text: str) -> bool:
        return bool(self.source_re.search(text))

    def lint(self, code: str) -> tuple[str, str]:
        """Run the pack's linter on ``code``. Returns (status, output) with
        status in ok|failed|skipped. Mirrors the repo's ``php_lint``, generalised."""
        if not self.lint_cmd:
            return "skipped", f"no linter configured for {self.name}"
        exe = shutil.which(self.lint_cmd[0])
        if not exe:
            return "skipped", f"{self.lint_cmd[0]} not found on PATH"
        suffix = next(iter(self.extensions))
        with tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False,
                                         encoding="utf-8") as f:
            f.write(code)
            tmp = f.name
        try:
            argv = [exe] + [a.format(file=tmp) for a in self.lint_cmd[1:]]
            r = subprocess.run(argv, capture_output=True, text=True, timeout=30)
            out = (r.stdout + r.stderr).replace(tmp, "<file>").strip()
            return ("ok" if r.returncode == 0 else "failed"), out
        except subprocess.TimeoutExpired:
            return "failed", "linter timed out"
        finally:
            Path(tmp).unlink(missing_ok=True)


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
_REGISTRY: dict[str, LanguagePack] = {}


def register(pack: LanguagePack) -> LanguagePack:
    _REGISTRY[pack.name] = pack
    return pack


def get(name: str) -> LanguagePack:
    return _REGISTRY[name]


def all_packs() -> list[LanguagePack]:
    return list(_REGISTRY.values())


def pack_for(path: str) -> LanguagePack | None:
    for p in _REGISTRY.values():
        if p.owns(path):
            return p
    return None


# Importing the packs registers them (side effect).
from . import php, python, node  # noqa: E402,F401
