#!/usr/bin/env python3
"""
run.py - Orchestrator CLI: analyze -> inject -> validate, per file.

This is the Claude-powered equivalent of the original project's two entry points
(v1 `run.php` and v2 `app.js`). It wires the stages together and writes, for each
input file, a modified `*.injected.php` plus a `*.injected.json` ground-truth
manifest.

Pipeline (per file, per requested bug)
--------------------------------------
  analyzer.find_sites()  -> ranked injection sites           (replaces static_analysis.php)
  magic.make_magics()    -> seeded trigger constant          (replaces randomString)
  injector.inject()      -> additive, magic-gated bug + meta  (replaces templates.js)
  validator.validate_*   -> php -l + additive + (optional) dynamic trigger/control

If a candidate fails STATIC validation, the next-ranked site is tried. If --dynamic
is given and the app is served, each surviving bug is also confirmed against the
running app and only `validated` bugs are kept as ground truth.

Usage
-----
  export ANTHROPIC_API_KEY=sk-ant-...
  python run.py samples/login.php --vuln xss
  python run.py 'app/*.php'       --vuln sqli --num-bugs 2 --seed 7
  python run.py samples/login.php --vuln xss --dynamic --base-url http://127.0.0.1:8000
  python run.py samples/login.php --vuln xss --dry-run   # list sites only, no injection
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
import time
from pathlib import Path

from config import VULN_CLASSES
from magic import make_magics
import analyzer
import injector
import synthesize
import validator


def inject_file(path: Path, args) -> dict:
    original = path.read_text(encoding="utf-8")
    coverage = None
    if args.coverage:
        # optional: a JSON list of executed 1-based line numbers for this file
        cov = json.loads(Path(args.coverage).read_text())
        coverage = cov.get(path.name) if isinstance(cov, dict) else cov

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_php = out_dir / f"{path.stem}.injected{path.suffix}"
    out_json = out_dir / f"{path.stem}.injected.json"

    manifest = {
        "input_file": str(path), "output_file": None,
        "vuln_class": args.vuln, "cwe": VULN_CLASSES[args.vuln]["cwe"],
        "seed": args.seed, "num_bugs_requested": args.num_bugs,
        "sites": [], "bugs": [], "usage": [], "success": False,
    }
    t0 = time.time()

    sites, usage = analyzer.find_sites(path.name, original, args.vuln,
                                       max_sites=args.max_sites, coverage=coverage)
    manifest["sites"] = sites
    manifest["usage"].append({"stage": "analyze", **usage})

    if args.dry_run:
        print(f"[DRY] {path} -> {len(sites)} site(s)")
        for s in sites:
            print(f"    #{s.get('rank')} line {s.get('anchor_line')}: "
                  f"{s.get('source')}  ({s.get('rationale')})")
        out_json.write_text(json.dumps(manifest, indent=2))
        manifest["success"] = bool(sites)   # a dry-run "succeeds" if it found sites
        return manifest

    magics = make_magics(args.seed, path.name, args.num_bugs, original)
    code = original          # bugs are applied cumulatively to one file
    site_idx = 0
    for bug_no, magic in enumerate(magics, 1):
        planted = False
        # try successive sites until one passes static validation
        while site_idx < len(sites):
            site = sites[site_idx]
            site_idx += 1
            if args.writer == "local":
                # Claude only chose the site; the edit is produced locally and
                # deterministically. Falls through to the next site (or, after the
                # last site, the caller may re-run with --writer llm) if no local
                # rule fits this site.
                try:
                    meta, candidate, iusage = synthesize.synth(
                        path.name, code, args.vuln, magic, site)
                except synthesize.LocalWriterUnsupported as e:
                    print(f"  bug {bug_no} @site#{site.get('rank')} local writer "
                          f"skipped: {e}", file=sys.stderr)
                    continue
            else:
                meta, candidate, iusage = injector.inject(path.name, code, args.vuln,
                                                          magic, site)
            manifest["usage"].append({"stage": f"inject-{bug_no}", **iusage})
            errors = validator.validate_static(code, candidate, meta, magic)
            if errors:
                print(f"  bug {bug_no} @site#{site.get('rank')} rejected: {errors}",
                      file=sys.stderr)
                continue
            code = candidate
            meta.update(bug_id=bug_no, site_rank=site.get("rank"),
                        anchor_line=site.get("anchor_line"),
                        vuln_class=args.vuln, cwe=VULN_CLASSES[args.vuln]["cwe"])
            manifest["bugs"].append(meta)
            planted = True
            break
        if not planted:
            print(f"  bug {bug_no}: no site survived validation", file=sys.stderr)
            break

    if manifest["bugs"]:
        out_php.write_text(code, encoding="utf-8")
        manifest["output_file"] = str(out_php)
        manifest["success"] = True

    # optional dynamic trigger/control confirmation against a running app
    if args.dynamic and manifest["bugs"]:
        rel = args.serve_as or out_php.name
        for bug in manifest["bugs"]:
            bug["validation"] = validator.validate_dynamic(
                args.base_url, rel, args.vuln, bug, bug["magic_value"])
        kept = [b for b in manifest["bugs"] if b["validation"]["validated"]]
        manifest["validated_bugs"] = len(kept)

    manifest["seconds"] = round(time.time() - t0, 2)
    out_json.write_text(json.dumps(manifest, indent=2))

    n = len(manifest["bugs"])
    status = "OK  " if n else "FAIL"
    print(f"[{status}] {path} -> {out_php if n else '(no output)'} | "
          f"{n} bug(s), {len(sites)} site(s), {manifest['seconds']}s")
    return manifest


def main() -> int:
    p = argparse.ArgumentParser(
        description="Claude-powered LAVA-style bug injection for PHP")
    p.add_argument("inputs", nargs="+",
                   help="PHP file(s) or globs, e.g. samples/login.php or 'app/*.php'")
    p.add_argument("--vuln", choices=sorted(VULN_CLASSES), default="xss")
    p.add_argument("--num-bugs", type=int, default=1, help="bugs to plant per file")
    p.add_argument("--max-sites", type=int, default=5,
                   help="how many candidate sites the analyzer returns per file")
    p.add_argument("--seed", type=int, default=0, help="seed for magic values")
    p.add_argument("--writer", choices=("local", "llm"), default="local",
                   help="local = Claude picks the site, a deterministic rule writes "
                        "the bug (default; XSS only). llm = Claude also writes the bug.")
    p.add_argument("--out-dir", default="injected")
    p.add_argument("--coverage", help="optional JSON of executed lines per file")
    p.add_argument("--dry-run", action="store_true",
                   help="only list candidate sites; do not inject")
    # dynamic validation
    p.add_argument("--dynamic", action="store_true",
                   help="fire witness/control against a running app")
    p.add_argument("--base-url", default="http://127.0.0.1:8000")
    p.add_argument("--serve-as", help="path the injected file is served at "
                   "(default: the injected file's basename)")
    args = p.parse_args()

    paths: list[Path] = []
    for pattern in args.inputs:
        matched = [Path(x) for x in glob.glob(pattern)] or [Path(pattern)]
        paths.extend(matched)

    results = []
    for path in paths:
        if not path.is_file():
            print(f"skip (not a file): {path}", file=sys.stderr)
            continue
        print(f"Analyzing {path} ...", file=sys.stderr)
        try:
            results.append(inject_file(path, args))
        except Exception as e:  # one file's failure must not abort the batch
            print(f"[FAIL] {path}: {type(e).__name__}: {e}", file=sys.stderr)
            results.append({"input_file": str(path), "success": False,
                            "error": f"{type(e).__name__}: {e}"})

    ok = sum(1 for r in results if r.get("success"))
    print(f"\n{ok}/{len(results)} file(s) injected successfully.")
    return 0 if ok == len(results) and results else 1


if __name__ == "__main__":
    sys.exit(main())
