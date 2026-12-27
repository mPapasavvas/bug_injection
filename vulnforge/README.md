# vulnforge — multi-app, multi-language LAVA-style bug injection

Extends this repo's single-file and WordPress bug-injection work to **a folder of
mixed web apps in several languages**, driven by **two agents** — an **injector**
that plants a gated, ground-truth-labelled bug and an **evaluator** that vets it —
running on **[OpenCode](https://opencode.ai)** so the LLM provider is swappable
(NVIDIA, Amazon Bedrock, local, Anthropic…). Site selection is **static** (no app
is run). Output is **one unified ground-truth manifest** across every app.

Every injected bug stays LAVA-shaped: a **source** (request input in scope) → a
**trigger** (an input value compared to a seeded magic constant) → a **sink** (the
unescaped echo / concatenated query / unguarded include). Without the magic value,
behaviour is byte-identical to the original — that is what makes the bug a
reproducible ground-truth label. See **[DESIGN.md](DESIGN.md)** for the full
rationale and how it reuses the existing tools.

## Pipeline

```
 folder of apps ─▶ discover (app + language) ─▶ static site-finder (hybrid:
 patterns + agent reachability-confirm) ─▶ INJECTOR agent ─▶ deterministic static
 gate (lint · additive · magic-only-on-added · sink-on-added · magic-gated) ─▶
 EVALUATOR agent (triggerable · native · no functional change; can bounce back) ─▶
 unified ground_truth.json + injected app tree
```

- **Static site-finding (hybrid).** Each language pack's safe-twin patterns find
  candidate hosts (an escaped echo / prepared query / guarded include with a
  request source nearby); a short agent pass confirms request-reachability and
  ranks. Reproducible candidate set, semantic reachability check. `--no-confirm`
  skips the agent pass (patterns only).
- **"No functional change", statically.** Argued structurally (DESIGN.md §6): the
  edit is additive, the magic value appears only on added lines, and the sink is
  reachable only behind a guard that compares an input to the magic constant. So
  for any non-magic input the path to the sink is never taken. The deterministic
  gate checks the necessary conditions; the evaluator agent confirms true guard
  dominance and plausibility.
- **Pluggable languages.** A language pack (`langpacks/`) declares file globs, a
  linter, safe-twin patterns, request-source patterns and sink hints. Shipped:
  **php** (`php -l`), **python** (`py_compile`), **node** (`node --check`). Adding
  a language is one pack.

## Install

```bash
cd vulnforge
pip install -e .            # provides the `vulnforge` command
# OpenCode (default backend) is a separate CLI: https://opencode.ai  (see §Providers)
```

No hard Python dependencies: the Ollama backend is pure stdlib and OpenCode is an
external CLI; `anthropic` is only needed for `--backend anthropic`
(`pip install -e '.[anthropic]'`).

## Usage

```bash
# list the sites it WOULD use, no LLM spend:
vulnforge inject ./apps --vuln xss,sqli,lfi --dry-run

# full run, reproducible, NVIDIA provider via OpenCode:
vulnforge inject ./apps --vuln xss,sqli,lfi --provider nvidia --seed 7

# plumbing test, no model/provider needed:
vulnforge inject ./samples --vuln xss,sqli,lfi --mock
```

Outputs land in `--out-dir` (default `vulnforge_out/`): the injected app tree under
`apps/`, and `ground_truth.json` — the unified manifest (per bug: `vuln_class`,
`cwe`, `app`, `language`, `file`, `line`, `source`, `magic_value`, `trigger`,
`sink_snippet`, `entry_path`, `witness`, `control`, `evaluation`, `validated`).

### Key flags

`--vuln xss,sqli,lfi` · `--num-bugs N` (target per app, per vuln) · `--per-file N`
(max bugs in one file per vuln; raise for dense injection) · `--seed N`
(reproducible magics) · `--backend {opencode,anthropic,ollama}` ·
`--provider {nvidia,amazon,anthropic}` / `--model <id>` · `--no-confirm` ·
`--max-rounds N` (injector↔evaluator) · `--base-url URL` (build a concrete
`witness_url`) · `--dry-run` · `--mock`.

## Providers (OpenCode)

The provider is configured in `vulnforge/opencode.json` (passed to OpenCode via
`OPENCODE_CONFIG`); nothing in the code is vendor-specific.

- **NVIDIA** — a custom OpenAI-compatible provider; set `NVIDIA_API_KEY`.
- **Amazon Bedrock** — the built-in `amazon-bedrock` provider (AWS credential
  chain; set the region in `opencode.json`).
- **Ollama** — auto-detected locally, or `--backend ollama`.
- **Anthropic** — built-in. Note: Anthropic models may refuse injection prompts
  via the cyber classifier, which is exactly why another provider is the default.

Agent definitions live in `vulnforge/agents/` and mirror the `agent` block in
`opencode.json`.

## Tests

```bash
cd vulnforge && python3 -m pytest -q      # or: python3 tests/test_core.py
```

The suite covers discovery, site-finding, seeded magics, the static validator, and
a full `--mock` end-to-end run that asserts every injected file still lints clean.

## Safety

Injected apps are deliberately vulnerable. Run them only in isolated lab
containers, exactly as the original project intends.
