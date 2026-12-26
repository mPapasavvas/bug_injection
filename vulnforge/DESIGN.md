# Multi-app vulnerability injection framework — design

*Draft for Marios's approval. Nothing is built yet; this is the plan.*

LAVA-style, ground-truth bug injection extended from one PHP file / one WordPress
app to **a folder of mixed web apps in several languages**, driven by **two
agents** (an injector and an evaluator) running on **OpenCode** so the LLM
provider is swappable. Site selection is **static** (no Docker/Xdebug). Output is
**one unified ground-truth manifest** across every app.

Working name for the new package: `vulnforge/` (open to a better name).

---

## 1. Requirements (confirmed with Marios)

1. **Two agents.** An **injector** plants a gated, ground-truth-labelled bug
   (LAVA shape: source → magic trigger → sink; silent without the magic value).
   An **evaluator** checks four things: (a) the injection was done properly and is
   **triggerable**, (b) it looks **native/plausible**, (c) it **does not change
   functionality**, and can **send the bug back to the injector to retry**
   (feedback loop).
2. **Static site selection.** No runtime coverage tracing. Find safe-twin hosts
   and injection points by static analysis of the source folder.
3. **Multi-language input.** The input is a folder of common web apps — WordPress,
   Joomla, Drupal, phpBB **and non-PHP apps** (Python/Flask/Django, Node/Express).
   Language handling is **pluggable**, not PHP-only.
4. **Vuln classes:** start with the three we already have — **XSS, SQLi, LFI**.
   More later only on request.
5. **Backend:** **OpenCode** as the agent runner, so different LLMs (NVIDIA,
   Amazon Bedrock, local, Anthropic…) plug in. Model/provider is **swappable**.
6. **Output:** **one** unified ground-truth manifest across all apps, matching the
   existing `manifest.app.json` shape (per bug: `vuln_class`, `cwe`, `file`,
   `line`, `source`, `magic_value`, `trigger`, `sink_snippet`, entry info,
   `witness`, and `validated`/validation evidence).

**Note for the thesis.** The existing code records that current Claude models run
a `cyber` classifier that refuses injection prompts. The OpenCode backend with
other providers is partly to work around that, so the provider stays **truly**
swappable — no Anthropic-only code paths.

---

## 2. What we reuse (unchanged logic, lifted from the existing tools)

| Reused piece | From | Role in new framework |
|---|---|---|
| `VULN_CLASSES` table (xss/sqli/lfi + sink/safe-twin/probe/witness hints) | `config.py`, `llm_bug_injection.py` | Becomes the PHP language pack's vuln table; the shape generalises per language. |
| Seeded magic-constant generation | `magic.py` / `make_magics` | Reproducible triggers, byte-for-byte replay. Unchanged. |
| Additive-diff guard, magic-only-on-added-lines, sink-on-added-line | `validator.py` / `validate` | The deterministic **static validator**, language-agnostic (works on any text). |
| `php -l` lint | `validator.py` | One entry in a per-language **parse/lint** map. |
| Injector prompt + metadata contract (`<metadata>` / `<modified_code>`) | `llm_bug_injection.py`, `injector.py` | Reused almost verbatim as the injector agent's instructions. |
| Trigger/control witness idea | `wa_validate.py`, `validator.validate_dynamic` | The evaluator's triggerability argument (done statically here, see §6). |
| Unified app-wide manifest (`manifest.app.json`) | `wa_inject.py` / `record` | Extended to span apps + languages (see §7). |

**Dropped:** the Docker/Xdebug/`wa_trace.py` coverage stage. Static site-finding
(§5) replaces it. Everything else carries over.

---

## 3. Architecture

```
  INPUT: folder of apps (mixed languages)
        │
        ▼
  ┌──────────────────┐   per app: detect language(s) → pick a LANGUAGE PACK
  │  app discovery   │   (php | python | node | …), each pack is a plugin
  └──────────────────┘
        │  candidate files + vuln classes
        ▼
  ┌──────────────────┐   STATIC site-finder (§5): rank "safe-twin" hosts with a
  │  site finder     │   request source in scope. No app is run. Pluggable per
  └──────────────────┘   language. → ranked sites.<app>.<vuln>.json
        │
        ▼
  ┌──────────────────┐   INJECTOR AGENT (OpenCode, swappable provider):
  │  injector agent  │   plant ONE additive, magic-gated bug at the top site;
  └──────────────────┘   return modified file + ground-truth metadata.
        │
        ▼
  ┌──────────────────┐   STATIC VALIDATOR (deterministic, no LLM):
  │ static validator │   parse/lint ok · additive · magic only on added lines ·
  └──────────────────┘   sink on an added line. Hard gate.
        │ pass
        ▼
  ┌──────────────────┐   EVALUATOR AGENT (OpenCode): judge (a) triggerable,
  │  evaluator agent │   (b) native/plausible, (c) no functional change (§6).
  └──────────────────┘   Verdict + reasons. Can BOUNCE BACK to injector.
        │           ▲
        │ accept    └── reject + feedback (≤ N rounds) ──┐
        ▼                                                │
  ┌──────────────────┐                                   │
  │ manifest writer  │  append bug to ONE unified        │
  └──────────────────┘  ground-truth manifest ───────────┘
        │
        ▼
  OUTPUT: injected app tree + ground_truth.json (all apps, all languages)
```

Two agents, one deterministic gate between and after them. The deterministic
validator stays as a cheap hard filter so the (costly) evaluator agent only ever
sees edits that are already syntactically valid and provably additive.

---

## 4. Language packs (the pluggability layer)

A **language pack** is a small plugin. Adding a language = adding one pack; no
core code changes. Each pack declares:

```python
class LanguagePack:
    name: str                       # "php" | "python" | "node"
    file_globs: list[str]           # ["**/*.php"], ["**/*.py"], ["**/*.js","**/*.ts"]
    def lint(code, path) -> (ok, msg)    # php -l | python -m py_compile | node --check
    safe_twins: dict[vuln, Pattern]      # escaped-output / prepared-query patterns
    source_patterns: Pattern             # how request input is read in this language
    sink_hints: dict[vuln, str]          # natural-language sink description for the agent
```

Shipped packs (start set):

- **php** — reuses today's patterns exactly: safe twins `esc_html|esc_attr|esc_url|
  htmlspecialchars` (XSS), `->prepare(` (SQLi), allow-list/`basename()` includes
  (LFI); sources `$_GET/$_POST/$_REQUEST/$_COOKIE`, `wp_unslash`, `sanitize_*`.
  Lint = `php -l`.
- **python** — safe twins: Jinja auto-escaped `{{ }}` / `markupsafe.escape` /
  `flask.escape` (XSS), parameterised `cursor.execute(sql, params)` / SQLAlchemy
  `text()` binds (SQLi), `os.path.join` + allow-list / `send_from_directory` (LFI);
  sources `request.args/form/values/cookies` (Flask), `request.GET/POST` (Django).
  Lint = `python -m py_compile`.
- **node** — safe twins: `res.render` / escaping template helpers / `escapeHtml`
  (XSS), parameterised `db.query(sql, params)` / placeholders (SQLi),
  `path.join(__dirname, …)` + allow-list (LFI); sources `req.query/body/params/
  cookies`. Lint = `node --check`.

The vuln classes (XSS/SQLi/LFI + CWE) stay central; each pack fills in the
language-specific *how*.

---

## 5. Static site-finding — **DECISION NEEDED** (see decision card)

This is the biggest change from the WordPress pipeline, which relied on runtime
coverage. Three ways to find injection sites statically, summarised here; the
decision card asks which to build. (Short version: I recommend the **hybrid**.)

- **A — Static pattern packs only.** Each language pack's regex/AST patterns scan
  for a safe twin with a request source nearby; rank and hand the top sites to the
  injector. Deterministic, cheap, fully reproducible; mirrors today's `wa_sites.py`.
  Weaker on exotic apps whose patterns we didn't anticipate, and "reachable by a
  real request" is inferred, not proven.
- **B — Agentic.** The OpenCode agent reads the app and chooses sites itself. Most
  flexible across unfamiliar frameworks; least reproducible and most token-cost;
  site quality varies by provider/model.
- **C — Hybrid (recommended).** Pattern packs produce cheap candidate sites, then
  a short agent pass confirms request-reachability and picks the best. Reproducible
  seed set + semantic reachability check, at modest token cost.

Because site selection is static, "reachable by a real HTTP request" is argued, not
measured; whichever option we pick, each bug records a concrete **witness request**
so it can be confirmed later if an app ever is deployed.

---

## 6. Evaluator & the "no functional change" check (static, no running app)

The evaluator agent returns a verdict on four axes; the first three are the ones
Marios listed.

1. **Done properly / triggerable.** The bug has all three LAVA parts and a concrete
   witness that would reach the sink. Checked by the agent against the diff + the
   recorded `witness`; the deterministic gate already proved the sink sits on an
   added line and the magic value is present.
2. **Native / plausible.** The added code matches surrounding style, uses natural
   identifiers (no `bug`/`magic`/`inject`), sits beside the real safe twin, and
   reads like code a developer could have written. This is the agent's main
   judgement call.
3. **No functional change — argued *structurally*, since we don't run the app:**
   - **Additive-diff** (deterministic): existing lines are not deleted/reordered/
     reformatted beyond the additive threshold.
   - **Magic-gate dominance** (the core argument): the injected sink is reachable
     **only** inside a branch whose condition requires an equality/compare against
     the seeded magic constant, and the magic constant appears **only** on added
     lines. Therefore, for any input that does not carry the magic value, the path
     to the sink is never taken and output is byte-identical to the original. The
     evaluator agent verifies this guard truly dominates the sink (no fall-through,
     no pre-existing path to the added code) and that no existing behaviour was
     weakened.
   - Result: functional equivalence for all non-magic inputs is a **structural
     property we can check without execution**, which is exactly why LAVA bugs are
     gated this way.
4. **Feedback loop.** On reject, the evaluator returns specific reasons; the
   injector retries at the same or next-ranked site, up to `--max-rounds` (default
   3). Only accepted bugs enter the manifest.

Optional later (not in v1 unless you want it): if an app *does* have a runtime, an
opt-in sandbox that replays the witness/control pair for live confirmation — the
existing `wa_validate.py` logic, kept behind a flag.

---

## 7. Unified ground-truth manifest

One `ground_truth.json` for the whole run, superset of today's `manifest.app.json`
per-bug shape, with app/language added so bugs from every app coexist:

```jsonc
{
  "generated_at": "…", "seed": 7,
  "provider": "nvidia", "model": "…",      // provenance of the run
  "apps": [{ "name": "wordpress", "root": "apps/wordpress", "language": "php" }],
  "bugs": [
    {
      "bug_id": "wordpress::wp-login.php::1",
      "app": "wordpress", "language": "php",
      "vuln_class": "xss", "cwe": "CWE-79",
      "file": "wp-login.php", "line": 212,
      "source": "$_GET['redirect_to']",
      "magic_value": "yr05",
      "trigger": "$_GET['m'] equals the magic value 'yr05'",
      "sink_snippet": "if ($m === 'yr05') { echo $redirect_to; }",
      "entry_request": "req-login", "entry_path": "/wp-login.php",
      "witness": { "method": "GET", "params": { "m": "yr05", "redirect_to": "<i>zq7</i>" } },
      "control": { "method": "GET", "params": { "m": "xxxx", "redirect_to": "<i>zq7</i>" } },
      "evaluation": { "triggerable": true, "native": true, "no_functional_change": true,
                      "rounds": 1, "notes": "…" },
      "validated": null                    // null = static only; set by optional sandbox
    }
  ],
  "counts": { "requested": 10, "injected": 9, "accepted": 8, "by_vuln": { "xss": 4, "sqli": 3, "lfi": 1 } }
}
```

Field names match the existing manifest where they already exist, so prior tooling
keeps working.

---

## 8. OpenCode integration (provider stays swappable)

- **Runner.** Both agents run headless via `opencode run "<prompt>" --model
  <provider>/<model> --agent <injector|evaluator> --format json --auto` (`--format
  json` gives newline-delimited JSON for scripts; `--auto` auto-approves
  non-denied permissions). We shell out and parse the JSON. A thin `backends/`
  layer keeps the old direct-Anthropic and Ollama paths too, selected by
  `--backend {opencode,anthropic,ollama}` — OpenCode is the default.
- **Agents.** Two OpenCode agent definitions (markdown/JSON) carry the injector and
  evaluator system prompts (lifted from the existing prompts). Restricted tool sets.
- **Providers.** Configured in `opencode.json`; nothing provider-specific in our
  code. NVIDIA = a custom openai-compatible provider (`settings.baseURL`, key via
  `env`). Amazon = the built-in `amazon-bedrock` provider (AWS cred chain,
  `settings.region`). Local = Ollama (auto-detected). Anthropic = built-in. The
  thesis point (Claude's cyber classifier) is handled by simply pointing `--model`
  at a non-Anthropic provider.

---

## 9. Proposed repo layout & CLI

```
vulnforge/
  vulnforge/
    __init__.py
    cli.py                  # inject folder/ --vuln xss,sqli,lfi --seed 7 …
    discover.py             # app + language detection
    sites.py                # static site-finder (per §5 decision)
    inject.py               # orchestrates injector agent + static validator
    evaluate.py             # evaluator agent + structural no-change check
    validator.py            # deterministic static checks (reused)
    magic.py                # reused, seeded
    manifest.py             # unified ground_truth.json writer
    backends/               # opencode (default) | anthropic | ollama
    langpacks/              # php.py | python.py | node.py  (pluggable)
    agents/                 # opencode agent defs: injector, evaluator
    opencode.json           # provider config template
  samples/                  # tiny multi-language lab apps (php, flask, express)
  tests/                    # unit tests + a --mock end-to-end run
  README.md  DESIGN.md
```

```bash
# plan only, no LLM spend:
vulnforge inject ./apps --vuln xss --dry-run
# full run, NVIDIA provider via OpenCode, reproducible:
vulnforge inject ./apps --vuln xss,sqli,lfi --provider nvidia --seed 7
# plumbing test, no provider:
vulnforge inject ./apps --mock
```

Opened as a PR to `mPapasavvas/bug_injection` on branch
`claude/project-thread-nsyycz` (new package alongside the existing tools, which
stay as the single-file / WordPress generations).

---

## 10. Open forks for your approval

1. **Static site-finding (§5)** — A pattern-only / B agentic / C hybrid.
   *Decision card posted.* My recommendation: **C (hybrid)**.
2. **Evaluator "no functional change" (§6)** — I propose the structural
   gate-dominance proof + additive-diff + the evaluator agent's review, with a live
   sandbox left as an opt-in extra. Confirm, or tell me you want the sandbox in v1.
3. **OpenCode setup (§8)** — OpenCode default with anthropic/ollama fallbacks, and
   provider config in `opencode.json`. Confirm the provider list to seed (NVIDIA +
   Amazon Bedrock + Ollama + Anthropic?).
4. **Scope of the start set** — ship php/python/node language packs and 3 tiny
   sample apps in v1? Or PHP-only packs first with the plugin seams in place?
