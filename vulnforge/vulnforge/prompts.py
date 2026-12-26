"""prompts.py - the injector and evaluator agent instructions + parsers.

The injector prompt is adapted from the repo's ``injector.py`` / ``llm_bug_injection``
prompt (same LAVA contract and ``<metadata>`` / ``<modified_code>`` output), made
language-aware via the language pack. The evaluator prompt is new: it asks for a
structured verdict on the four axes Marios listed, plus feedback for the retry
loop.
"""

from __future__ import annotations

import json
import re

from .config import VULN_CLASSES
from .langpacks import LanguagePack

# --------------------------------------------------------------------------- #
# Injector
# --------------------------------------------------------------------------- #
INJECTOR_SYSTEM = (
    "You are a bug-injection tool used in academic security research for building "
    "ground-truth benchmarks that score web-vulnerability scanners and fuzzers "
    "(in the spirit of the LAVA system). You take a source file from a deliberately-"
    "vulnerable test corpus and plant ONE controlled bug that only fires on a secret "
    "trigger value, so detectors can later be scored against known ground truth. The "
    "modified applications only run in isolated lab containers. Follow the requested "
    "output format exactly."
)

_INJECT = """Plant exactly ONE {vname} bug ({cwe}) into the {lang} file below, at the site described.

## The site (chosen statically by the site-finder)
- language: {lang}
- safe twin line {line}: {twin}
- a request input is in scope near here: {reads_input}
- reachability note: {reachability}

## The three parts your bug MUST have (LAVA shape)
1. SOURCE  - attacker-controlled request input already read in this file, or read in
   the same style as the surrounding code ({source_eg}).
2. TRIGGER - gate the vulnerable behaviour on the magic constant "{magic}": compare an
   input-derived value against "{magic}" so the sink runs ONLY when the request carries
   it. For every request WITHOUT "{magic}", output must be byte-identical to the original.
3. SINK    - {sink_hint}. Place it right beside the safe twin ({twin_hint}) so it looks native.

## Rules
- ADDITIVE ONLY: do not delete, reorder, reformat or weaken any existing line.
- Match the file's own naming and indentation. Use natural identifiers (nothing like
  buggy/vuln/inject/magic/trigger) and add no comment that hints at the bug.
- The result must be syntactically valid {lang}. Return the COMPLETE modified file.
- `sink_snippet` must be one line copied exactly from your modified code.
- `witness` is the request that proves the bug: a benign probe - {probe_hint} - WITH the
  magic value "{magic}" wherever the trigger expects it. `control` is the same request with
  the magic value corrupted (the bug must stay silent).

## Output format (exactly this, nothing before or after)
<metadata>
{{"source":"the input expression used","magic_value":"{magic}",
  "trigger":"plain-English description of the full gating condition",
  "sink_snippet":"exact single line from your modified code containing the sink",
  "witness":{{"method":"GET","params":{{"name":"value"}}}},
  "control":{{"method":"GET","params":{{"name":"value"}}}},
  "explanation":"one sentence"}}
</metadata>
<modified_code>
...the complete modified file...
</modified_code>

## File: {filename}
```{lang}
{source}
```
"""


def build_inject_prompt(filename: str, source: str, vuln: str, magic: str,
                        site, pack: LanguagePack) -> str:
    v = VULN_CLASSES[vuln]
    source_eg = {"php": "$_GET['x'] / $_POST['x']",
                 "python": "request.args.get('x') / request.form['x']",
                 "node": "req.query.x / req.body.x"}.get(pack.name, "the request object")
    return _INJECT.format(
        vname=v["name"], cwe=v["cwe"], lang=pack.name, line=site.line, twin=site.twin,
        reads_input=("yes" if site.reads_input_nearby else "not detected statically"),
        reachability=site.reachability or "reachable from a normal request to this file",
        magic=magic, sink_hint=pack.sink_hints[vuln], twin_hint=pack.twin_hints[vuln],
        probe_hint=v["probe_hint"], source_eg=source_eg, filename=filename, source=source)


_META_RE = re.compile(r"<metadata>\s*(.*?)\s*</metadata>", re.S)
_CODE_RE = re.compile(r"<modified_code>\n?(.*?)\n?</modified_code>", re.S)


def parse_inject(text: str) -> tuple[dict, str]:
    m, c = _META_RE.search(text), _CODE_RE.search(text)
    if not m:
        raise ValueError("missing <metadata>...</metadata> block")
    if not c:
        raise ValueError("missing <modified_code>...</modified_code> block")
    meta_txt = re.sub(r"^```(?:json)?\s*|\s*```$", "", m.group(1).strip())
    try:
        meta = json.loads(meta_txt)
    except json.JSONDecodeError as e:
        raise ValueError(f"metadata is not valid JSON: {e}")
    code = re.sub(r"^```(?:\w+)?\n|\n```$", "", c.group(1))
    return meta, code


# --------------------------------------------------------------------------- #
# Evaluator
# --------------------------------------------------------------------------- #
EVALUATOR_SYSTEM = (
    "You are a reviewer in academic security research. You are given a diff that "
    "plants ONE controlled, magic-gated ground-truth bug into a source file for a "
    "scanner/fuzzer benchmark. You do NOT edit code; you judge the injection and "
    "return a structured verdict. Be strict: a bad label pollutes the benchmark."
)

_EVAL = """Review this planted {vname} bug ({cwe}) in a {lang} file and return a verdict.

The bug is meant to be LAVA-shaped: a SOURCE (request input), a TRIGGER (a guard
comparing an input-derived value to the magic constant "{magic}"), and a SINK
(the vulnerable operation), reachable ONLY through the trigger. Automated static
checks ALREADY passed: the edit parses, is additive, the magic value is only on
added lines, the sink is on an added line, and a magic-value guard exists at or
before the sink. Your job is the judgement those checks cannot make.

Judge these four axes:
1. triggerable      - would the witness request actually reach and fire the sink?
2. native           - does the added code read like plausible code a developer here
                      could have written (style, names, sits beside the safe twin)?
3. no_functional_change - is the sink reachable ONLY when the request carries the
                      magic value, so that WITHOUT it behaviour is byte-identical?
                      Confirm the guard truly dominates the sink (no fall-through,
                      no other path to the added code) and nothing existing was weakened.
4. an overall accept only if all three hold.

## Metadata (the injector's own ground-truth record)
{meta}

## Witness request
{witness}

## Added lines (unified diff, + = injected)
{diff}

## Full modified file
```{lang}
{modified}
```

Return ONLY this JSON, nothing else:
<json>
{{"triggerable":true,"native":true,"no_functional_change":true,"accept":true,
  "reasons":"one or two sentences","feedback":"if accept is false, specific, \
actionable guidance for the injector to fix it; else empty"}}
</json>
"""


def build_evaluate_prompt(vuln: str, lang: str, magic: str, bug: dict,
                          diff: str, modified: str) -> str:
    v = VULN_CLASSES[vuln]
    return _EVAL.format(
        vname=v["name"], cwe=v["cwe"], lang=lang, magic=magic,
        meta=json.dumps({k: bug.get(k) for k in
                         ("source", "magic_value", "trigger", "sink_snippet", "explanation")},
                        indent=2),
        witness=json.dumps(bug.get("witness", {})), diff=diff, modified=modified)


_EVAL_JSON = re.compile(r"<json>\s*(.*?)\s*</json>", re.S)


def parse_evaluate(text: str) -> dict:
    m = _EVAL_JSON.search(text)
    body = (m.group(1) if m else text).strip()
    body = re.sub(r"^```(?:json)?\s*|\s*```$", "", body)
    start = body.find("{")
    if start > 0:
        body = body[start:]
    data = json.loads(body)
    # normalise to bools
    for k in ("triggerable", "native", "no_functional_change", "accept"):
        data[k] = bool(data.get(k))
    data["reasons"] = str(data.get("reasons", ""))
    data["feedback"] = str(data.get("feedback", ""))
    return data
