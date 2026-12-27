"""cli.py - vulnforge command line.

    vulnforge inject ./apps --vuln xss,sqli,lfi --seed 7 --provider nvidia
    vulnforge inject ./apps --vuln xss --dry-run      # list sites, no LLM spend
    vulnforge inject ./apps --mock                    # plumbing test, no provider

Walks the input folder, finds apps and their languages, and for each
(app, vuln) finds hybrid static sites and drives the injector + static gate +
evaluator loop, writing injected files into an output tree and every accepted bug
into one unified ground-truth manifest.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from . import langpacks
from .backends import make_backend
from .config import (DEFAULT_BACKEND, DEFAULT_OPENCODE_MODEL, MAX_REMOVED_LINES,
                     MAX_ROUNDS, VULN_CLASSES)
from .discover import discover, scan_app
from .inject import inject_at_site
from .magic import make_magics
from .manifest import Manifest
from .sites import find_sites

# convenience provider -> default opencode model id (override with --model)
PROVIDER_MODELS = {
    "anthropic": "anthropic/claude-sonnet-5-5",
    "nvidia": "nvidia/qwen2.5-coder-32b-instruct",
    "amazon": "amazon-bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0",
}


def _build_backend(args):
    if args.mock:
        return make_backend("mock")
    if args.backend == "opencode":
        model = args.model or (PROVIDER_MODELS.get(args.provider) if args.provider
                               else DEFAULT_OPENCODE_MODEL)
        cfg = Path(__file__).resolve().parent / "opencode.json"
        return make_backend("opencode", model=model,
                            config=str(cfg) if cfg.exists() else None)
    if args.backend == "anthropic":
        return make_backend("anthropic", **({"model": args.model} if args.model else {}))
    if args.backend == "ollama":
        return make_backend("ollama", **({"model": args.model} if args.model else {}))
    raise SystemExit(f"unknown backend {args.backend!r}")


def _dry_run(apps, vulns):
    for app in apps:
        print(f"\n# app: {app.name}  ({', '.join(app.languages)})")
        for vuln in vulns:
            sites = find_sites(app, vuln, backend=None, confirm=False)
            print(f"  {vuln}: {len(sites)} candidate site(s)"
                  f" ({sum(s.reads_input_nearby for s in sites)} with input in scope)")
            for s in sites[:8]:
                flag = "*" if s.reads_input_nearby else " "
                print(f"    {flag} {s.file}:{s.line}  [{s.language}]  {s.twin[:70]}")
    return 0


def cmd_inject(args) -> int:
    vulns = [v.strip() for v in args.vuln.split(",") if v.strip()]
    for v in vulns:
        if v not in VULN_CLASSES:
            raise SystemExit(f"unknown vuln class {v!r}; choose from {sorted(VULN_CLASSES)}")

    apps = discover(args.input)
    if not apps:
        print(f"No apps with recognised source under {args.input}", file=sys.stderr)
        return 1
    print(f"Discovered {len(apps)} app(s): "
          + ", ".join(f"{a.name}[{'/'.join(a.languages)}]" for a in apps))

    if args.dry_run:
        return _dry_run(apps, vulns)

    backend = _build_backend(args)
    out_root = Path(args.out_dir)
    man = Manifest(seed=args.seed, backend_desc=backend.describe(), base_url=args.base_url)

    for app in apps:
        # copy the app into the output tree; inject into the copy, originals untouched
        out_app = out_root / "apps" / app.name
        if out_app.exists():
            shutil.rmtree(out_app)
        shutil.copytree(app.root, out_app)
        copy = scan_app(app.name, out_app)
        man.add_app(app.name, str(out_app), copy.languages)

        for vuln in vulns:
            man.requested += args.num_bugs
            sites = find_sites(copy, vuln, backend=backend, confirm=not args.no_confirm)
            # Select up to num_bugs best-ranked sites, at most --per-file per file.
            per_file_count: dict[str, int] = {}
            selected = []
            for s in sites:
                if len(selected) >= args.num_bugs:
                    break
                if per_file_count.get(s.file, 0) >= args.per_file:
                    continue
                selected.append(s)
                per_file_count[s.file] = per_file_count.get(s.file, 0) + 1
            print(f"\n[{app.name}/{vuln}] {len(sites)} candidate site(s), {len(selected)} selected")

            # Group by file and inject BOTTOM-UP within each file: inserting at a
            # lower line never shifts the (higher) line numbers of sites still to do.
            by_file: dict[str, list] = {}
            for s in selected:
                by_file.setdefault(s.file, []).append(s)
            injected = 0
            for rel, fsites in by_file.items():
                for site in sorted(fsites, key=lambda s: s.line, reverse=True):
                    pack = langpacks.get(site.language)
                    cur = (out_app / rel).read_text(encoding="utf-8", errors="replace")
                    magic = make_magics(args.seed, f"{app.name}::{rel}::{vuln}::{site.line}", 1, cur)[0]
                    res = inject_at_site(out_app, rel, site, vuln, magic, pack,
                                         backend, args.max_rounds, args.max_removed)
                    if res is None:
                        continue
                    (out_app / rel).write_text(res.code, encoding="utf-8")
                    man.add_bug(app.name, site.language, vuln, rel, res.bug,
                                res.evaluation, res.rounds)
                    injected += 1
                    print(f"  [OK] {rel}:{res.bug.get('line')}  {vuln}  "
                          f"(rounds={res.rounds}, accept={res.evaluation.get('accept')})")
            if injected < args.num_bugs:
                print(f"  [note] injected {injected}/{args.num_bugs} {vuln} bug(s) in {app.name} "
                      f"(limited by sites found / --per-file {args.per_file})", file=sys.stderr)

    path = man.write(out_root / "ground_truth.json")
    d = man.to_dict()["counts"]
    print(f"\n{d['injected']} bug(s) injected, {d['accepted']} accepted "
          f"({d['by_vuln']}) -> {path}")
    print(f"Injected app tree -> {out_root / 'apps'}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vulnforge",
                                description="Multi-app, multi-language LAVA-style bug injection")
    sub = p.add_subparsers(dest="cmd", required=True)
    inj = sub.add_parser("inject", help="inject bugs into a folder of apps")
    inj.add_argument("input", help="folder containing one or more web apps")
    inj.add_argument("--vuln", default="xss",
                     help="comma list from " + ",".join(sorted(VULN_CLASSES)))
    inj.add_argument("--num-bugs", type=int, default=1, help="target bugs per (app, vuln)")
    inj.add_argument("--per-file", type=int, default=1,
                     help="max bugs in one file per vuln class (raise for dense injection)")
    inj.add_argument("--out-dir", default="vulnforge_out")
    inj.add_argument("--seed", type=int, default=0)
    inj.add_argument("--backend", default=DEFAULT_BACKEND,
                     choices=["opencode", "anthropic", "ollama"])
    inj.add_argument("--provider", help="convenience: nvidia|amazon|anthropic (opencode)")
    inj.add_argument("--model", help="model id (backend-specific; overrides --provider)")
    inj.add_argument("--no-confirm", action="store_true",
                     help="skip the agent reachability-confirm pass (patterns only)")
    inj.add_argument("--max-rounds", type=int, default=MAX_ROUNDS)
    inj.add_argument("--max-removed", type=int, default=MAX_REMOVED_LINES)
    inj.add_argument("--base-url", help="if set, build a concrete witness_url per bug")
    inj.add_argument("--dry-run", action="store_true", help="list sites only, no LLM calls")
    inj.add_argument("--mock", action="store_true", help="no model; plumbing test")
    inj.set_defaults(func=cmd_inject)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
