#!/usr/bin/env python3
"""
v1_static.py - a Claude-improved re-implementation of webfuzz bug_injection v1.

Legacy webfuzz v1 (`webfuzz/bug_injection/v1`) is a STATIC injector: you point
`php run.php <dir>` at a directory of PHP files and, for each file, it picks the
deepest-nested loop/if, pairs two random tainted variables into a templated
`buggyFunction()` call, pretty-prints the WHOLE file back out, and OVERWRITES it.
No website, no runtime, no database.

This tool keeps that exact contract -- STATIC, directory-in, NO DEPLOYED SITE --
but replaces every weak operation legacy v1 performs. The ONLY network use is a
single analysis call per file (semantic taint + reachability + safe-twin, i.e.
the two steps legacy v1 does badly). Every other step -- choosing the data, the
magic value, writing the bug, and validating it -- is deterministic local code.
See V1_VS_LEGACY.md for the operation-by-operation mapping.

Key differences from legacy v1 (all improvements):
  * never overwrites the source: injected copies go to a separate --out-dir tree;
  * seeded magics + a deterministic edit => a run replays byte-for-byte;
  * every bug is additive, native, and unique (no shared `buggyFunction` marker);
  * emits per-bug ground truth + an aggregate manifest, not just a count;
  * actually validates (`php -l` + additive/magic/sink checks); legacy v1 did not.

Usage (mirrors `php run.php <dir>`, but safe and validated):
    export ANTHROPIC_API_KEY=...
    python v1_static.py <php_dir> --vuln xss --out-dir injected_tree
    python v1_static.py <php_dir> --vuln xss --dry-run     # list sites only (still 1 call/file)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

from config import VULN_CLASSES
from magic import make_magics
import analyzer
import synthesize
import validator

# Directories legacy v1 would also choke on; never worth injecting into.
SKIP = re.compile(r"(^|/)(vendor|node_modules|\.git|tests?)(/|$)")


def find_php_files(root: Path) -> list[Path]:
    """OP 1 - recurse the project for .php files (deterministic, no API)."""
    return [p for p in sorted(root.rglob("*.php"))
            if not SKIP.search(p.relative_to(root).as_posix())]


def inject_one(path: Path, root: Path, args) -> tuple[dict, str | None]:
    """Run the improved static pipeline on one file.

    Returns (per-file record, injected_code_or_None). Makes exactly one API call
    (the analyzer); the rest is local.
    """
    original = path.read_text(encoding="utf-8", errors="replace")
    rel = path.relative_to(root).as_posix()
    rec = {
        "file": rel, "vuln_class": args.vuln, "cwe": VULN_CLASSES[args.vuln]["cwe"],
        "seed": args.seed, "sites": 0, "api_calls": 0, "bugs": [], "status": "fail",
    }

    # OP 2/3/4 - the SINGLE API call: read the file semantically, do sanitizer-
    # aware taint, and return reachable safe-twin sites ranked. Replaces legacy
    # v1's AST reprint + syntactic taint + deepest-nesting heuristic.
    sites, usage = analyzer.find_sites(path.name, original, args.vuln,
                                       max_sites=args.max_sites)
    rec["sites"] = len(sites)
    rec["api_calls"] = 1
    rec["analyze_usage"] = usage

    if args.dry_run:
        rec["status"] = "dry"
        rec["site_list"] = [{"rank": s.get("rank"), "anchor_line": s.get("anchor_line"),
                             "source": s.get("source"), "safe_twin": s.get("safe_twin")}
                            for s in sites]
        return rec, None

    # OP 6 - seeded, reproducible magics (replaces random 3-char string).
    magics = make_magics(args.seed, path.name, args.num_bugs, original)

    code = original
    site_idx = 0
    for bug_no, magic in enumerate(magics, 1):
        planted = False
        while site_idx < len(sites):
            site = sites[site_idx]
            site_idx += 1
            # OP 5/7 - deterministic LOCAL writer: native, additive, unique bug
            # on the analyzer-chosen source/safe-twin (replaces random var pairing
            # + the shared buggyFunction template). No API call.
            try:
                meta, candidate, _ = synthesize.synth(path.name, code, args.vuln,
                                                      magic, site)
            except synthesize.LocalWriterUnsupported as e:
                print(f"    site#{site.get('rank')} skipped: {e}", file=sys.stderr)
                continue
            # OP 10 - deterministic static validation (no deployed site needed).
            errors = validator.validate_static(code, candidate, meta, magic)
            if errors:
                print(f"    site#{site.get('rank')} rejected: {errors}", file=sys.stderr)
                continue
            code = candidate
            meta.update(bug_id=bug_no, site_rank=site.get("rank"),
                        anchor_line=site.get("anchor_line"))
            rec["bugs"].append(meta)
            planted = True
            break
        if not planted:
            print(f"    bug {bug_no}: no site survived validation", file=sys.stderr)
            break

    rec["status"] = "ok" if rec["bugs"] else "fail"
    return rec, (code if rec["bugs"] else None)


def main() -> int:
    p = argparse.ArgumentParser(
        description="Static, no-deployed-site bug injection (improved webfuzz v1)")
    p.add_argument("php_dir", help="directory of PHP files (recursed, like v1's run.php)")
    p.add_argument("--vuln", choices=sorted(VULN_CLASSES), default="xss",
                   help="legacy v1 is XSS-only; the local writer supports xss")
    p.add_argument("--num-bugs", type=int, default=1, help="bugs per file")
    p.add_argument("--max-sites", type=int, default=5, help="candidate sites per file")
    p.add_argument("--seed", type=int, default=0, help="seed for reproducible magics")
    p.add_argument("--out-dir", default="injected_tree",
                   help="injected copies are written here (the source is never overwritten)")
    p.add_argument("--max-files", type=int, default=0, help="stop after N files (0 = all)")
    p.add_argument("--dry-run", action="store_true",
                   help="list sites only; still makes the 1 analysis call per file")
    args = p.parse_args()

    root = Path(args.php_dir).resolve()
    if not root.is_dir():
        sys.exit(f"not a directory: {root}")

    files = find_php_files(root)
    if args.max_files > 0:
        files = files[:args.max_files]
    if not files:
        sys.exit(f"no .php files under {root}")

    out_root = Path(args.out_dir)
    out_root.mkdir(parents=True, exist_ok=True)

    manifest = {
        "tool": "v1_static (improved webfuzz v1)", "source_dir": str(root),
        "vuln_class": args.vuln, "seed": args.seed, "deployed_site": False,
        "files": [], "total_bugs": 0, "total_api_calls": 0,
    }
    t0 = time.time()

    for path in files:
        rel = path.relative_to(root).as_posix()
        print(f"Analyzing {rel} ...", file=sys.stderr)
        try:
            rec, code = inject_one(path, root, args)
        except Exception as e:  # one file must not abort the batch
            print(f"[FAIL] {rel}: {type(e).__name__}: {e}", file=sys.stderr)
            manifest["files"].append({"file": rel, "status": "error",
                                      "error": f"{type(e).__name__}: {e}"})
            continue

        manifest["total_api_calls"] += rec.get("api_calls", 0)
        if code is not None:
            out_path = out_root / path.relative_to(root)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(code, encoding="utf-8")
            rec["output_file"] = str(out_path)
        manifest["files"].append(rec)
        manifest["total_bugs"] += len(rec.get("bugs", []))
        n = len(rec.get("bugs", []))
        tag = "DRY " if args.dry_run else ("OK  " if n else "FAIL")
        print(f"[{tag}] {rel} -> {n} bug(s), {rec['sites']} site(s)")

    manifest["seconds"] = round(time.time() - t0, 2)
    man_path = out_root / "manifest.json"
    man_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    ok = sum(1 for f in manifest["files"] if f.get("status") == "ok")
    # legacy-v1-style summary line, plus the honest API-call count
    print(f"\nTotal number of bugs: {manifest['total_bugs']} "
          f"across {len(files)} file(s) ({ok} injected). "
          f"API calls: {manifest['total_api_calls']} (1/file, analysis only). "
          f"Ground truth -> {man_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
