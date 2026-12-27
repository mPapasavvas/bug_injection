"""Unit tests for the deterministic pieces: discovery, site-finding, magic,
the static validator, and a full --mock end-to-end run. No LLM/network needed.

Run from the repo's ``vulnforge/`` directory:  python3 -m pytest -q
(or: python3 tests/test_core.py)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vulnforge import langpacks                      # noqa: E402
from vulnforge.discover import discover              # noqa: E402
from vulnforge.magic import make_magics              # noqa: E402
from vulnforge.sites import find_candidates          # noqa: E402
from vulnforge.validator import validate_static      # noqa: E402

SAMPLES = ROOT / "samples"


def test_packs_registered():
    names = {p.name for p in langpacks.all_packs()}
    assert {"php", "python", "node"} <= names


def test_discover_three_apps():
    apps = {a.name: a for a in discover(SAMPLES)}
    assert {"php_guestbook", "flask_notes", "express_board"} <= set(apps)
    assert apps["php_guestbook"].languages == ["php"]
    assert apps["flask_notes"].languages == ["python"]
    assert apps["express_board"].languages == ["node"]


def test_magic_reproducible_and_absent():
    src = "nothing here"
    a = make_magics(7, "app::f", 3, src)
    b = make_magics(7, "app::f", 3, src)
    assert a == b and len(set(a)) == 3
    assert all(m not in src for m in a)


def test_sites_found_per_vuln():
    apps = {a.name: a for a in discover(SAMPLES)}
    for vuln in ("xss", "sqli", "lfi"):
        cands = find_candidates(apps["php_guestbook"], vuln)
        assert cands, f"no php {vuln} site"
        assert any(c.reads_input_nearby for c in cands)


def test_validator_accepts_good_additive_gated_edit():
    pack = langpacks.get("php")
    original = "<?php\n$x = $_GET['x'] ?? '';\necho htmlspecialchars($x);\n"
    modified = ("<?php\n$x = $_GET['x'] ?? '';\necho htmlspecialchars($x);\n"
                "if (($_GET['t'] ?? '') === 'ab12') { echo $_GET['x'] ?? ''; }\n")
    bug = {"sink_snippet": "if (($_GET['t'] ?? '') === 'ab12') { echo $_GET['x'] ?? ''; }"}
    errors = validate_static(original, modified, bug, "ab12", pack)
    assert errors == [], errors
    assert bug["line"] == 4


def test_validator_rejects_ungated():
    pack = langpacks.get("php")
    original = "<?php\n$x = $_GET['x'] ?? '';\necho htmlspecialchars($x);\n"
    # magic present on an added line, but no comparison guard -> rejected
    m1 = original + "echo $_GET['x']; // ab12\n"
    e1 = validate_static(original, m1, {"sink_snippet": "echo $_GET['x']; // ab12"}, "ab12", pack)
    assert any("guard" in e for e in e1), e1


def test_validator_rejects_magic_on_existing_line():
    pack = langpacks.get("php")
    # the magic already occurs in the original -> its presence can't prove gating
    original = "<?php\n$x = $_GET['x'] ?? '';\n// seed ab12\necho htmlspecialchars($x);\n"
    m = original + "if (($_GET['t'] ?? '')==='ab12'){ echo $_GET['x']; }\n"
    e = validate_static(original, m, {"sink_snippet": "if (($_GET['t'] ?? '')==='ab12'){ echo $_GET['x']; }"}, "ab12", pack)
    assert any("pre-existing line" in x for x in e), e


def test_validator_rejects_nonadditive():
    pack = langpacks.get("php")
    # a big original; the edit rewrites most of it -> not additive
    original = "<?php\n" + "".join(f"$v{i} = {i};\n" for i in range(30))
    modified = "<?php\n" + "".join(f"$w{i} = {i};\n" for i in range(30)) + \
        "if (($_GET['t'] ?? '')==='ab12'){ echo $_GET['x']; }\n"
    e = validate_static(original, modified,
                        {"sink_snippet": "if (($_GET['t'] ?? '')==='ab12'){ echo $_GET['x']; }"},
                        "ab12", pack)
    assert any("additive" in x for x in e), e


def test_mock_end_to_end(tmp_path):
    from vulnforge.cli import main
    out = tmp_path / "out"
    rc = main(["inject", str(SAMPLES), "--vuln", "xss,sqli,lfi",
               "--mock", "--out-dir", str(out), "--base-url", "http://127.0.0.1:8080"])
    assert rc == 0
    man = json.loads((out / "ground_truth.json").read_text())
    assert man["counts"]["injected"] >= 3
    assert man["counts"]["accepted"] == man["counts"]["injected"]
    # every injected file still lints clean in its language
    for b in man["bugs"]:
        pack = langpacks.get(b["language"])
        app_root = out / "apps" / b["app"]
        status, msg = pack.lint((app_root / b["file"]).read_text())
        assert status in ("ok", "skipped"), f"{b['file']}: {status} {msg}"
        assert b["magic_value"] and b["line"] and b["witness"]["params"]


def test_per_file_multiple_bugs(tmp_path):
    """--per-file lets several bugs land in the same file, all still lint-clean."""
    from vulnforge.cli import main
    out = tmp_path / "out"
    rc = main(["inject", str(SAMPLES / "php_guestbook"), "--vuln", "xss",
               "--num-bugs", "2", "--per-file", "2", "--mock", "--out-dir", str(out)])
    assert rc == 0
    man = json.loads((out / "ground_truth.json").read_text())
    # php_guestbook has two XSS safe twins in index.php -> expect 2 bugs, same file
    xss = [b for b in man["bugs"] if b["vuln_class"] == "xss"]
    assert len(xss) == 2, man["counts"]
    assert len({b["file"] for b in xss}) == 1, "both bugs should be in index.php"
    assert len({b["line"] for b in xss}) == 2, "the two bugs must be on different lines"
    assert len({b["magic_value"] for b in xss}) == 2, "distinct magic values"
    pack = langpacks.get("php")
    status, msg = pack.lint((out / "apps" / "php_guestbook" / "index.php").read_text())
    assert status in ("ok", "skipped"), msg


if __name__ == "__main__":
    import tempfile
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            if "tmp_path" in fn.__code__.co_varnames[:fn.__code__.co_argcount]:
                with tempfile.TemporaryDirectory() as d:
                    fn(Path(d))
            else:
                fn()
            print(f"ok   {fn.__name__}")
            passed += 1
        except Exception as e:
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
