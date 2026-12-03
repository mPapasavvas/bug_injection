# Why LLM-driven bug injection beats the template injector — an analysis

A comparison of two tools injecting into the **same** WordPress 6.8.3 file,
`wp-signup.php` (1053 lines), captured in `demo_webfuzz_wp/` and
`demo_claude_wp/`. The goal of both tools is identical: plant controlled,
ground-truth vulnerabilities so a fuzzer/scanner can be scored against them.

This report separates **observed facts** (measured from the two demos) from
**assumptions/hypotheses** (reasoned explanations that would need a live run to
confirm). It argues the LLM approach is better not because it plants *more* bugs
— it plants far fewer — but because the bugs it plants are *valid benchmark
instances* and the template tool's largely are not.

---

## 1. Observed facts

| Metric | webfuzz v1 (template) | Claude injector |
|---|---:|---:|
| Bugs injected | **51** | **1** |
| Lines changed (diff) | **1524** | **5** |
| Of which, actual bug lines | 51 | 3 |
| Remaining changed lines | **~1473 (pure reformatting)** | 2 (trailing newline) |
| Injection form | one shared `('buggyFunction')($a,$b,'XXX')` call + 1 appended stub | unique, file-native `<?php if … : ?>` block |
| Anchored to an existing safe sink? | no | yes — WP's own `esc_attr($user_email)` |
| `php -l` | clean | clean |
| Per-bug ground truth (source/trigger/sink/witness) | no (only a count) | yes (JSON manifest) |
| Same tool on `samples/login.php` | **0 bugs** | 1 bug (dynamically validated) |

Two facts dominate the rest of the analysis:

- **The template tool rewrites the whole file.** 51 bugs are single-line calls,
  yet 1524 lines changed — ~1473 of them are the `nikic/php-parser` pretty-printer
  reformatting untouched code.
- **Its bugs are arbitrary param pairings.** The injected calls echo one request
  parameter when *another, unrelated* one matches a magic value:
  `('buggyFunction')($_POST['user_email'], $_POST['WPLANG'], 'KU3')`,
  `(…)($_POST['WPLANG'], $_POST['blog_title'], 'c6i')`, etc. The two parameters in
  each pair have no semantic relationship.

---

## 2. What the LLM does better, and why

Each subsection states the **claim**, the **evidence** in the demos, and the
**assumption** (the mechanism we infer but have not exhaustively proven).

### 2.1 Reachability instead of a depth proxy
- **Claim.** The LLM injects where a real HTTP request executes; the template tool
  injects where the AST happens to be deeply nested.
- **Evidence.** webfuzz's site rule is "control-flow depth ≥ maxDepth−2"
  (`bug_injection.php`); it has no notion of HTTP reachability, and it fired 51
  times across the file. On `login.php` the same rule produced **0** bugs because
  that file had no spare unused tainted parameters — its trigger is structural, not
  reachability-based.
- **Assumption.** A large fraction of the 51 bugs sit on paths a normal signup
  request never takes (deep validation branches, multisite-only code), so they are
  **dead ground truth** — present in the file but never triggerable. The LLM
  instead anchored to a line (`esc_attr($user_email)`) that renders on the main
  form, which is reachable. *Confirming this needs a dynamic harness (not in this
  repo): fire each of the 51 witnesses and count how many actually reflect.*

### 2.2 Context-aware "safe-twin" anchoring vs semantically arbitrary pairings
- **Claim.** The LLM plants the *unsafe sibling of code that already exists*,
  guaranteeing the data is user-controlled, reflected, and in a real output
  context. The template tool echoes one parameter gated on an unrelated one.
- **Evidence.** The LLM bug echoes `$user_email` unescaped right beside WordPress's
  own `esc_attr($user_email)` — same datum, one escaped, one not. webfuzz emits
  `echo $_POST['WPLANG']` gated on `$_POST['user_email']==='KU3'`; `WPLANG` may
  never otherwise appear in the page and the gate parameter is unrelated to it.
- **Assumption.** A benchmark bug should model a *realistic* developer mistake
  (forgetting to escape a value that is displayed). The safe-twin construction does
  this by design; the arbitrary-pairing construction produces vulnerabilities that
  do not resemble real code and whose "sink" may have no natural rendering path.

### 2.3 Native, unique bugs vs a single detectable signature (construct validity)
- **Claim.** This is the most important point for a *fuzzer benchmark*. Every
  template bug shares one lexical signature; the LLM's are each unique.
- **Evidence.** All 51 webfuzz bugs are `('buggyFunction')(…)` calls plus one
  `function buggyFunction($param1,$param2,$magic){…}` stub. A detector can score
  100% by grepping for that string. The LLM bug has no shared marker — it is an
  ordinary WP template conditional.
- **Assumption.** A scanner/fuzzer evaluated on the template corpus is really being
  measured on "can it find `buggyFunction`," not "can it find XSS." That is a
  **construct-validity failure**: the benchmark does not measure the capability it
  claims to. The LLM corpus avoids the shared artifact, so detection scores reflect
  real vulnerability-finding ability.

### 2.4 Additive, minimal edits vs whole-file rewrite
- **Claim.** The LLM change is additive and auditable; the template change mutates
  the entire file.
- **Evidence.** 5 changed lines (3 bug + a newline) vs 1524 (~1473 reformatting).
- **Assumption.** Two consequences follow. (a) *Auditability*: the LLM diff lets a
  researcher confirm by inspection that behaviour is identical unless the magic
  value is present — the defining property of a LAVA bug. The 1524-line webfuzz
  diff makes that inspection impractical and risks perturbing untargeted behaviour.
  (b) *Formatting as a confound*: reformatting changes token/whitespace structure
  across the whole file, which can itself shift a scanner's behaviour independently
  of the injected bug.

### 2.5 Robustness across inputs (quality over count)
- **Claim.** The LLM is stable across very different files; the template tool
  oscillates between under- and over-injection.
- **Evidence.** webfuzz: 0 on `login.php`, 51 on `wp-signup.php`. LLM: 1 solid bug
  on each.
- **Assumption.** webfuzz's output count is governed by an incidental structural
  property (how many tainted parameters remain unused on a nesting path), not by how
  many good injection opportunities the file actually contains. Its 51 is
  *uncontrolled over-injection*, not 51 vetted bugs; its 0 on `login.php` is a false
  negative on a file that clearly *has* a safe-twin opportunity (which the LLM
  found).

### 2.6 Richer, machine-checkable ground truth
- **Claim.** The LLM emits a per-bug record enabling automated validation; the
  template tool emits only a count.
- **Evidence.** `wp-signup.injected.json` carries `source`, `trigger`,
  `sink_snippet`, `witness`, and `control` per bug — which drove the dynamic
  trigger/control check that confirmed the `login.php` bug. webfuzz writes
  `//Total number of bugs added in this file: 51` and nothing per-bug.
- **Assumption.** Without a witness per bug there is no way to automatically verify
  that each of the 51 bugs actually fires, so the "51" cannot be trusted as *51
  working* bugs — only as 51 insertions.

### 2.7 Semantic taint beyond the AST (root cause)
- **Claim.** The upstream reason for 2.1–2.2 is that the LLM reasons about meaning,
  not syntax.
- **Evidence.** webfuzz's taint pass (`static_analysis.php`) is intraprocedural and
  syntactic: it tracks `$_GET/$_POST` through assignments but is blind to
  sanitizers (`esc_attr`, `htmlspecialchars`) and to framework data flow. The LLM
  recognised `esc_attr($user_email)` *as* an escaped sink and used it as the anchor.
- **Assumption.** Sanitizer-blindness is exactly why the template tool cannot build
  a "safe twin" bug and must fall back to arbitrary pairings; closing that gap in a
  static analyser is hard (it is a general taint+sanitizer-modelling problem),
  whereas the LLM gets it from language understanding for free.

---

## 3. What this means for the thesis claim

The headline is **not** "the LLM injects more bugs" — it injects fewer. It is:

> The template injector optimises for *quantity of insertions*; the LLM optimises
> for *validity of each ground-truth instance*. For a benchmark whose purpose is to
> score detectors, validity is what matters, and on all four validity axes —
> reachability, realism, non-signature (construct validity), and
> behaviour-preservation — the LLM output is stronger, while the template output is
> partly dead, uniformly signatured, and delivered inside a whole-file rewrite.

A fuzzer scored on the webfuzz corpus is substantially scored on pattern-matching
`buggyFunction` against reformatted code; a fuzzer scored on the LLM corpus is
scored on finding a realistic, reachable, uniquely-written XSS. The second is the
benchmark the thesis actually wants.

---

## 4. Honest caveats (threats to this comparison)

- **Not apples-to-apples on count.** The LLM was asked for 1 bug; webfuzz injects
  as many as its rule fires. A fairer count comparison would ask the LLM for N bugs
  and measure *validated yield*, not raw count.
- **The LLM WordPress bug is static-validated only.** `php -l` + additive + magic
  checks passed, but it was **not** dynamically fired against a live WordPress
  (that needs a dynamic WordPress harness with multisite, not included here). So "reachable" is argued,
  not yet proven, for the WP case — only the `login.php` bug was dynamically
  confirmed.
- **Some of webfuzz's 51 may be genuine.** `buggyFunction` echoes `$param2` raw, so
  any that sit on a reachable, rendered path are real reflected XSS. The claim is
  that the *proportion* of valid, realistic, non-signatured bugs is low — not that
  all 51 are dead.
- **Reformatting is a side effect, not the method.** webfuzz could in principle
  print only changed nodes; the whole-file rewrite is an artifact of using a
  pretty-printer. It still matters because it is what the tool actually produces.

## 5. The one experiment that would settle it (future work)

Serve the injected `wp-signup.php` from both tools on a dynamic WordPress harness
(a running instance with multisite — not part of this static repo), fire every
bug's trigger and a control, and report **validated yield** (bugs that
fire on trigger and stay silent on control) and **signature leakage** (detection
rate of a trivial `grep buggyFunction` baseline). Expected result from the facts
above: comparable or higher validated yield for the LLM at a fraction of the
insertions, and near-100% trivial-baseline detection for the template corpus vs
near-0% for the LLM corpus.
