# A Claude-improved webfuzz **v1** — operation by operation

Legacy webfuzz v1 (`webfuzz/bug_injection/v1`) is a **static** injector: you point
it at a directory of PHP files and it rewrites them in place. No website, no
runtime, no database. `v1_static.py` keeps exactly that contract — **static,
directory-in, no deployed site** — but replaces each weak operation. The **only**
network use is a single analysis call per file; everything else is deterministic
local code.

## The ten operations legacy v1 performs, and what replaces each

| # | Legacy v1 operation | Where (legacy) | Problem | Replacement | API? |
|---|---|---|---|---|---|
| 1 | **Walk the project** — recurse a directory, process every `.php` | `run.php` | — (fine) | same: recursive `*.php` walk, skipping `vendor/`, `node_modules/`, `tests/` | No |
| 2 | **Parse to an AST** with nikic/php-parser | `static_analysis.php` | the AST is only used to *reprint* the file later (op 8), which reformats everything | we keep the file as text; the model reads its structure semantically instead of us reprinting an AST | No |
| 3 | **Taint analysis** — track vars from `$_GET/$_POST`, intraprocedural, syntactic | `static_analysis.php` | **sanitizer-blind** (treats `esc_html($x)` as a sink), misses flow through helpers/arrays/framework accessors | **Claude** performs semantic taint: real request-derived data, and it *recognises* already-escaped uses | **Yes** |
| 4 | **Pick the site** — the deepest-nested `if`/`while`/`for` (`depth ≥ maxDepth−2`) | `bug_injection.php` | nesting depth is a proxy for "hard to reach", unrelated to whether a real HTTP request runs the line | **Claude** returns sites ranked by real reachability + an adjacent **safe twin** to anchor to | **Yes** (same call as #3) |
| 5 | **Choose the data** — two **random** distinct tainted vars | `addBug()` (`rand`) | the two params are semantically unrelated; the "sink" may never render | deterministic: use the analyzer's identified in-scope `source` beside its safe twin | No |
| 6 | **Make the magic value** — random 3-char string | `generateRandomString` | unseeded ⇒ **unreproducible** campaign | `magic.py`: seeded from `(seed, filename, index)` ⇒ replays byte-for-byte | No |
| 7 | **Build the bug** — a `('buggyFunction')($a,$b,$m)` call + one shared `buggyFunction` stub | `addBug()` | every bug shares one lexical signature → a detector scores 100% by `grep buggyFunction` | `synthesize.py`: an additive, magic-gated native echo beside the safe twin, **unique per site**, no shared marker | No |
| 8 | **Emit the file** — pretty-print the whole AST, **overwrite the source** | `bug_injection.php` | ~1473 lines of pure reformatting noise; destroys the original | insert 2 lines; write to a **separate output tree**, never touch the source | No |
| 9 | **Record** — append `//Total number of bugs` footer; sum a count | `run.php` | a count only — no way to know which bugs are real or how to fire them | per-bug JSON ground truth (`source`/`trigger`/`sink_snippet`/`witness`/`control`) + an aggregate `manifest.json` | No |
| 10 | **Validate** — *(none)* | — | no `php -l`, no additivity check; a broken edit ships silently | deterministic static checks: `php -l` + additive-diff guard + magic-on-added-line + sink-on-added-line | No |

## The result

- **API calls: exactly one per file** — the analyzer, which merges operations 3
  and 4 (the two things legacy v1 does badly). Asking for N bugs or trying the
  next-ranked site after a rejection adds **zero** further calls.
- **No deployed site.** Like legacy v1 this is purely static: file in, injected
  file out. (Optional dynamic trigger/control confirmation would need a running
  app and is not part of this static tool.)
- **Everything that must be exact is local**: the data chosen, the magic, the
  edit, and all validation are deterministic code, so a run replays bit-for-bit.

> Legacy v1 is 100% deterministic but deterministically wrong at the one hard
> step (where to inject, on what data). We spend a single model call there and
> keep deterministic local code for every mechanical step — including, unlike
> legacy v1, actually validating the result.

Run it with `v1_static.py` — see its header for usage.
