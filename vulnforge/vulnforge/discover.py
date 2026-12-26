"""discover.py - find the apps in an input folder and their language(s).

The input is a folder that may hold several web apps in different languages. An
"app" is each immediate subdirectory of the input root (or the root itself if it
holds source files directly). For each app we record which language packs own
files inside it, so later stages inject per (app, language, vuln).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import langpacks


@dataclass
class App:
    name: str
    root: Path
    # language name -> list of relative file paths owned by that pack
    files_by_lang: dict[str, list[str]] = field(default_factory=dict)

    @property
    def languages(self) -> list[str]:
        return sorted(self.files_by_lang)


def scan_app(name: str, root: str | Path) -> App:
    """Scan one directory as a single app (used to re-scan an output copy)."""
    return _scan_app(name, Path(root).resolve())


def _scan_app(name: str, root: Path) -> App:
    app = App(name=name, root=root)
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(root).as_posix()
        pack = langpacks.pack_for(f.name)
        if pack is None or pack.skip(rel):
            continue
        app.files_by_lang.setdefault(pack.name, []).append(rel)
    return app


def discover(input_dir: str | Path) -> list[App]:
    """Return the apps under ``input_dir``.

    Each immediate subdirectory that contains source we understand is one app.
    If the root itself holds such files (a single app passed directly), it is
    returned as one app named after the folder.
    """
    root = Path(input_dir).resolve()
    if not root.is_dir():
        raise NotADirectoryError(root)

    apps: list[App] = []
    for child in sorted(root.iterdir()):
        if child.is_dir() and not child.name.startswith("."):
            app = _scan_app(child.name, child)
            if app.files_by_lang:
                apps.append(app)

    # Root-level source (passed a single app directly)?
    root_app = _scan_app(root.name, root)
    # only count root files that are not already inside a discovered sub-app
    sub_dirs = {a.root for a in apps}
    root_direct = {lang: [p for p in files
                          if (root / p).parent not in sub_dirs
                          and not any(str(root / p).startswith(str(d) + "/") for d in sub_dirs)]
                   for lang, files in root_app.files_by_lang.items()}
    root_direct = {lang: files for lang, files in root_direct.items() if files}
    if root_direct:
        apps.insert(0, App(name=root.name, root=root, files_by_lang=root_direct))
    return apps
