# Where this tool calls the Claude API — and why that is better than webfuzz

This document states exactly **which steps make a Claude API call**, which steps
are plain deterministic local code, and why that division beats the legacy
webfuzz injector (`webfuzz/bug_injection`). It is about the *shape of the
pipeline*, not the quality of a single bug (that is argued in `ANALYSIS.md`).

The headline: **we call the model for one thing only — deciding *where* a bug
can validly go — and write the bug itself with deterministic local code.** The
model never emits the PHP that ships in the default configuration.

---

## 1. The pipeline and where the API is called

The injector is static — a file (`run.py`) or a whole directory (`v1_static.py`)
in, injected copies out. No deployed site.

| Stage | Module | Claude API call? | What it does |
|---|---|---|---|
| **Analyze** | `analyzer.py` | **Yes — 1 call per file** | Reads the file and returns a ranked **JSON list of sites**: `anchor_line`, the request `source` in scope, the adjacent escaped **safe twin**, a reachability note, a suggested witness. No code is written here. |
| Magic | `magic.py` | No | Seeded, reproducible trigger constant. |
| **Inject** | `synthesize.py` (default, `--writer local`) | **No** | A fixed local rule writes the bug: duplicate the safe-twin datum, drop the escaping, wrap it in `if ($trigger === 'MAGIC') { … }`. Deterministic. |
| | `injector.py` (opt-in, `--writer llm`) | Yes — 1 call per bug (+ retries) | Claude returns the whole modified file. Kept only for comparison. |
| **Validate** | `validator.py` | No | `php -l`, additive-diff guard, magic-on-added-line, and optional dynamic trigger/control over **HTTP** (not the API). |

**Default run (`--writer local`): exactly one API call per file — the analyzer.**
Asking for N bugs, or trying successive sites after a rejection, adds **zero**
extra calls (the analyzer already returned the ranked list; the local writer
loops over it for free). `v1_static.py` is the same, once per file across a
directory.

---

## 2. What we deliberately keep OFF the API

Everything that must be exact, repeatable, or auditable is local code, on purpose:

- **The edit itself** — a template-free but deterministic text rule. Same site +
  same seed ⇒ byte-identical output, every time.
- **Magic-value generation** — seeded (`magic.py`), so a whole campaign replays
  bit-for-bit. No model randomness.
- **Validation** — `php -l`, the additive-diff check, and the dynamic
  trigger/control fire are mechanical pass/fail checks. A model has no place
  judging whether its own bug is valid.

The model is used for the **one** decision that needs semantic understanding of
the program and that deterministic tooling gets wrong: *given this file, where is
a reachable line, next to an already-escaped use of attacker-controlled data,
that a real HTTP request executes?*

---

## 3. Three ways to build this, and why ours wins

| | **webfuzz (legacy)** | **Naïve LLM** | **This tool (default)** |
|---|---|---|---|
| Find the site | `static_analysis.php`: syntactic AST taint + "deepest nesting". No HTTP reachability, sanitizer-blind. | Ask the model. | **1 model call** → semantic site: reachable, sanitizer-aware, safe-twin-anchored. |
| Write the bug | `templates.js` / `buggyFunction()` stamp. | Ask the model to return the **whole file**. | **Deterministic local rule.** |
| API calls / file | 0 | ≥1, often more (retries), whole-file in + out | **1** (analysis only) |
| Reproducible | yes | no (model samples; retries diverge) | **yes** (seeded + deterministic edit) |
| Big files | n/a | **truncate** at max_tokens → fails | **fine** (model returns small JSON, not the file) |
| Edit footprint | whole-file reformat (~1473 noise lines) | model's discretion | **+2 lines, 0 removed** |
| Detector signature | shared `buggyFunction` string → grep finds 100% | varies | **none** — ordinary gated conditional |

### vs. webfuzz
webfuzz uses **no** API — it is fully deterministic, which sounds cheaper, but it
is deterministically *wrong* at the only hard step. Its syntactic taint pass is
blind to sanitizers and to whether a line is reachable by a real request, so it
over-injects into dead/validated code (see `ANALYSIS.md` §2.1, §2.7) and falls
back to semantically arbitrary parameter pairings. We **keep webfuzz's
determinism for the edit** and spend a single targeted model call only where
webfuzz's static analysis fails: judging reachability + safe-twin + taint.

### vs. a naïve "let the LLM do it all"
Handing the model the whole file and taking back a whole modified file is what
our own `--writer llm` mode does, and it is strictly worse for a benchmark
generator: non-reproducible, it truncates on large WordPress core files, it costs
a full file of output tokens per bug plus retries, and returning complete
modified vulnerable files is exactly what triggered empty/refused responses in
earlier runs. Restricting the model to **emitting a JSON site description**
removes all four problems at once.

---

## 4. Consequences

- **Cost** — default run: one analyzer call per file (small JSON out), cached
  system prompt + source via `cache_control`, so extra bugs/retries re-read from
  cache.
- **Reproducibility** — seeded magics + a deterministic writer mean a thesis run
  replays byte-for-byte; only the analyzer's JSON could vary, and it is logged in
  each manifest's `usage`.
- **Scale** — no whole-file return means no `max_tokens` truncation, so large
  core files (`class-wpdb.php`, etc.) are reachable, which the whole-file LLM path
  could not do.
- **Auditability & safety** — the shipped PHP is produced by a rule you can read
  in `synthesize.py`, not sampled from a model, and the model is asked only to
  *analyze*, never to *produce a working exploit file*.

> One-line version: **webfuzz is deterministic but picks the wrong spot; the
> naïve LLM picks a good spot but is costly, non-reproducible, and truncates.
> This tool uses one targeted model call to pick the spot and deterministic local
> code to make the edit — the strengths of both, the weaknesses of neither.**
