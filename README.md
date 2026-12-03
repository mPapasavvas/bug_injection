# Claude-powered bug injection for PHP web apps

A re-implementation of `webfuzz/bug_injection` (Demetris Kaizer's automated
LAVA-style vulnerability injector) that replaces the hand-written static-analysis
and template engines with **Claude API** calls. It does the same job — plant
controlled, magic-gated, ground-truth bugs into vanilla PHP apps so a fuzzer /
scanner benchmark can be scored against known ground truth — but it finds
injection points semantically and writes native-looking bugs instead of stamping
out rigid templates.

Target model: **`claude-opus-4-8`** (set `ANTHROPIC_API_KEY` first).

---

## Why Claude? What the original did manually

The original project has two engines. Here is what each did, the limitation, and
what the Claude version does instead.

### 1. Finding *where* to inject

| Original | Limitation | Claude version (`analyzer.py`) |
|---|---|---|
| `v1/src/static_analysis.php` + `global.php`: an AST walk (nikic/php-parser) that tracked which vars come from `$_GET/$_POST/$_REQUEST`, measured control-flow **depth**, and called the deepest nesting the best spot. `v2`'s `findInputs()` scraped `<form>` fields. | Taint tracking is intraprocedural and syntactic — it misses flows through helper functions, arrays, superglobal aliases, and framework accessors, and it is **blind to sanitizers** (`htmlspecialchars`), so it proposes "sinks" that are actually safe. "Deepest nesting" is a poor proxy for "a real HTTP request can reach this." | Claude reads the file semantically and returns a **ranked list of sites**, each with the request-derived source in scope, a nearby **"safe twin"** (an already-escaped echo / prepared query) to anchor against, a reachability note, and a suggested witness request. Optionally takes real line-coverage as a hint. |

### 2. Writing *the bug*

| Original | Limitation | Claude version (`injector.py`) |
|---|---|---|
| `v2/node/bug_templates/templates.js` (6 fixed snippets) wrapped by `bugTemplateOne/Two/Three`, which bury a payload under a digit-by-digit `if ($magic_number[i]==='<char>')` chain padded with filler `if(true){}` blocks. `v1` injected a generic `buggyFunction()`. | The templates are rigid and obviously synthetic, so a benchmark built from them tests *template pattern-matching*, not real bug finding. | Claude writes an **additive, magic-gated** bug in the file's own style, sitting beside the safe twin. It still has the three LAVA parts (source → magic trigger → sink) and is still silent unless the magic value is supplied, but it reads like plausible developer code. |

### 3. Validating it

| Original | Limitation | Claude version (`validator.py`) |
|---|---|---|
| `isBugValid()` string-matched the response against **4 hard-coded XSS payloads**; no syntax check, no additivity check. | Brittle and XSS-only; no guarantee the edit was additive or even valid PHP. | **Static:** `php -l` lint, additive-diff guard (reject if too many original lines changed), magic-only-on-added-lines, sink-on-added-line. **Dynamic (optional):** fire the **witness** (with magic) and a **control** (magic corrupted) against the running app and keep only bugs that *fire on trigger and stay silent on control*. |

### 4. Misc manual pieces Claude also absorbs
- **Field population** (`populateFieldsRandomly` → 6 random constants that usually failed validation and never reached the sink): the injector proposes concrete witness/control inputs per bug.
- **Magic generation** (`randomString`, unreproducible): now seeded (`magic.py`), so a whole campaign replays byte-for-byte.
- **Bug catalogue** (`templates.js`): now a small declarative table in `config.py` — adding a vuln class is one dict entry, no new template code.

---

## Files

| File | Role | Replaces |
|---|---|---|
| `config.py` | Model id, token limits, the `VULN_CLASSES` table (xss / sqli / lfi), additivity threshold, magic settings. | `bug_templates/templates.js`, constants in `global.php` |
| `magic.py` | Seeded, collision-free magic-constant generation. | `randomString` / `generateRandomString` |
| `claude_client.py` | One `ask()` wrapper around the Anthropic SDK: streaming, adaptive thinking, prompt caching, plus `<json>` / `<tag>` extraction helpers. | — (new) |
| `analyzer.py` | Stage 1 — ranked injection **sites** from a source file. | `static_analysis.php`, `global.php`, `findInputs()` |
| `injector.py` | Stage 2 — plant one additive, magic-gated bug + ground-truth metadata. | `bug_injection.php`, `bugTemplate*`, `addBug` |
| `validator.py` | Stage 3 — static (`php -l` + additive/magic/sink checks) and optional dynamic trigger/control. | `isBugValid()` + the roll-back logic |
| `run.py` | Orchestrator CLI: analyze → inject → validate per file; writes `*.injected.php` + `*.injected.json`. | `v1/src/run.php`, `v2/node/app.js` |
| `samples/login.php` | A tiny lab target with built-in "safe twins" to try it on. | `v2/bug_examples/*` |
| `requirements.txt` | `anthropic` (required), `requests` (only for `--dynamic`). | — |

---

## Workflow

```
            ┌─────────────┐   ranked sites   ┌────────────┐  additive bug   ┌─────────────┐
 source ───▶│ analyzer.py │ ───────────────▶ │ injector.py│ ──────────────▶ │ validator.py│
 .php       │  (Claude)   │  + safe twins    │  (Claude)  │  + ground-truth │ php -l /    │
            └─────────────┘                  └────────────┘   metadata      │ trigger-    │
                   ▲                               ▲                        │ control     │
            coverage hint (opt.)          seeded magic (magic.py)           └─────────────┘
                                                                                   │
                                                                   *.injected.php + *.injected.json
```

Per file, for each requested bug:
1. **analyze** — Claude returns up to `--max-sites` ranked sites.
2. **magic** — a seeded constant is drawn for this bug.
3. **inject** — Claude plants an additive, magic-gated bug at the top-ranked
   surviving site; metadata records source / trigger / sink / witness / control.
4. **validate (static)** — if `php -l`, additivity, magic, or sink checks fail,
   the bug is rejected and the **next-ranked site** is tried.
5. **validate (dynamic, optional)** — with `--dynamic`, fire witness vs control
   against the running app; only `validated` bugs are counted as ground truth.

Each injected bug is LAVA-shaped: a **source** (request input already in scope), a
**trigger** (an input value compared to the seeded magic constant), and a **sink**
(the unescaped echo / concatenated query / unguarded include). For every request
that does **not** carry the magic value, behaviour is identical to the original —
that is what makes the bug a reproducible ground-truth label.

---

## Setup

The project `.venv` already has `anthropic`; `requests` (only needed for
`--dynamic`) and `php` (for `php -l`) are installed too — there is no
compile/build step. To set up elsewhere: `pip install -r requirements.txt`.

The API key lives in `../.claude_api/api_key`, not in the environment. Supply it
per-run (it is never printed), and use the venv's python:

```bash
# from this directory
PY=../.venv/bin/python
KEY=$(cat ../.claude_api/api_key)
```

## Usage

```bash
# 1. See where it WOULD inject, no API spend on injection:
ANTHROPIC_API_KEY=$KEY $PY run.py samples/login.php --vuln xss --dry-run

# 2. Plant one reflected-XSS bug (seeded = reproducible):
ANTHROPIC_API_KEY=$KEY $PY run.py samples/login.php --vuln xss --seed 7

# 3. Multiple bugs, a different class:
ANTHROPIC_API_KEY=$KEY $PY run.py 'app/*.php' --vuln sqli --num-bugs 2 --seed 7

# 4. Confirm bugs against a running app (trigger/control):
php -S 127.0.0.1:8000 -t injected &
ANTHROPIC_API_KEY=$KEY $PY run.py samples/login.php --vuln xss --seed 7 --dynamic \
    --base-url http://127.0.0.1:8000 --serve-as login.injected.php
```

Outputs land in `injected/` (override with `--out-dir`):
- `login.injected.php` — the modified file (original + planted bugs).
- `login.injected.json` — the manifest: candidate `sites`, each `bug`
  (`source`, `magic_value`, `trigger`, `sink_snippet`, `witness`, `control`,
  `anchor_line`), per-stage token `usage`, and, after `--dynamic`, the
  `validation` evidence (fired on trigger / silent on control).

### Key flags
`--vuln {xss,sqli,lfi}` · `--num-bugs N` · `--max-sites N` · `--seed N`
(reproducible magics) · `--coverage cov.json` (executed lines per file, to bias
site selection toward proven-reachable code) · `--dynamic` + `--base-url` +
`--serve-as` for live confirmation · `--dry-run` to list sites only.

---

## Verified run (`samples/login.php`, `--vuln xss --seed 7`)

The analyzer returned two sites, both anchored to a real `htmlspecialchars` safe
twin (semantic — not the original's control-flow-depth heuristic). The injector
planted this additive, magic-gated branch next to the escaped echo on line 11:

```php
    echo '<p>Welcome, ' . htmlspecialchars($user, ENT_QUOTES, 'UTF-8') . '</p>';  // original safe twin

    if ($msg === 'yr05') {                      // magic trigger (seeded)
        echo '<p>Welcome, ' . $user . '</p>';   // injected unsafe sink
    }
```

`php -l` is clean, and live trigger/control confirms it (`"validated": true`):

```
trigger  ?user=<i>zq7</i>&msg=yr05  ->  ...<p>Welcome, <i>zq7</i></p>...   # fires, unescaped
control  ?user=<i>zq7</i>&msg=hello ->  ...&lt;i&gt;zq7&lt;/i&gt;...       # silent, identical to stock
```

No `buggyFunction`, no digit-by-digit `if($magic[i]===...)` scaffolding, no filler
`if(true){}` — just code a developer could plausibly have written, which is the
point: the benchmark then tests real bug-finding, not template-pattern-matching.

---

## Notes & extension points

- **Directory / whole-corpus injection.** `v1_static.py` recurses a directory and
  injects into every `.php` file (a static, no-deployed-site drop-in for webfuzz
  v1 — see `V1_VS_LEGACY.md`). Feed either entry point `--coverage cov.json` to
  bias site selection toward lines proven to execute, when you have such a map.
- **Adding a vuln class.** Add one entry to `VULN_CLASSES` in `config.py`
  (name, cwe, sink/safe-twin/probe hints). No template code to write — the
  analyzer and injector prompts read the table.
- **Cost.** `claude_client.ask()` streams and marks the system prompt and source
  file with `cache_control`, so retries and multiple bugs per file re-read them
  from cache. Check `cache_read` in each manifest `usage` entry.
- **Safety.** Injected apps are deliberately vulnerable — run them only in
  isolated lab containers, exactly as the original project intended.
