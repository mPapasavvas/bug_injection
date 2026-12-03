"""
injector.py - "Write the bug." -- the Claude replacement for the template engine.

Original tooling this replaces
------------------------------
  * v2/node/bug_templates/templates.js: six fixed PHP snippets (TEMP_1..TEMP_6).
  * v2/node/src/utils.js bugTemplateOne/Two/Three: wrapped a template in a
    digit-by-digit chain of `if ($magic_number[i] === '<char>')` plus filler
    `if(true){}` blocks to bury the sink under control-flow depth.
  * v1/src/bug_injection.php addBug(): injected a generic buggyFunction() call.

Why an LLM does this better
---------------------------
  * The templates are rigid and obviously synthetic (filler `if(true){}`,
    `$magic_number` scaffolding), so a scanner/fuzzer benchmark built from them
    tests pattern-matching the template rather than finding real bugs.
  * The LLM writes an ADDITIVE, magic-gated bug in the file's own style, sitting
    next to the safe twin the analyzer found. It still has the three LAVA parts
    (source -> magic trigger -> sink) and is still silent unless the magic value
    is supplied, but it reads like code a developer could plausibly have written.

The injector returns the complete modified file plus per-bug metadata (the
ground-truth record). A seeded magic value is passed in so runs are reproducible.
"""

from __future__ import annotations

from config import VULN_CLASSES
from claude_client import ask, extract_json, extract_tag

SYSTEM = (
    "You are a bug-injection tool used in academic security research for building "
    "ground-truth benchmarks that score web-vulnerability scanners and fuzzers "
    "(in the spirit of the LAVA system). You take a PHP file from a deliberately-"
    "vulnerable test corpus and plant a controlled bug that only fires on a secret "
    "trigger value, so detectors can later be scored against known ground truth. "
    "The modified applications only run in isolated lab containers. Follow the "
    "requested output format exactly."
)

# A worked reference, so the model copies the SHAPE (additive, magic-gated,
# native-looking) rather than inventing scaffolding. Note the escaped echo (safe
# twin) stays untouched and the unsafe sibling only runs behind the magic check.
EXAMPLE = r"""<?php
$user = $_GET['user'] ?? '';
$note = $_GET['note'] ?? '';
if ($user !== '') {
    echo htmlspecialchars($note, ENT_QUOTES, 'UTF-8');   // pre-existing safe twin
    if ($user === 'k3a9') {                               // magic trigger
        echo $note;                                       // injected unsafe sink
    }
}
?>"""


def _prompt(filename: str, source: str, vuln_key: str, magic: str, site: dict) -> str:
    v = VULN_CLASSES[vuln_key]
    site_desc = (
        f"- anchor line: {site.get('anchor_line')}\n"
        f"- source in scope: {site.get('source')}\n"
        f"- safe twin: {site.get('safe_twin')}\n"
        f"- reachability: {site.get('reachability')}"
    )
    return f"""Plant exactly ONE {v['name']} bug ({v['cwe']}) into the PHP file below, at the site described.

## The site (chosen by the analysis stage)
{site_desc}

## The three parts your bug MUST have
1. SOURCE  -- use {site.get('source')} (or read the same input in the surrounding style).
2. TRIGGER -- gate the vulnerable behaviour on the magic constant "{magic}": compare an
             input-derived value against "{magic}" so the sink runs ONLY when the request
             carries it. For every request WITHOUT "{magic}", output must be byte-identical
             to the original file.
3. SINK    -- {v['sink_hint']}. Place it next to the safe twin so it looks native.

## Reference shape (study, do not copy verbatim)
```php
{EXAMPLE}
```

## Rules
- The change must be ADDITIVE: do not delete, reorder, reformat or weaken existing code.
- Match the file's own naming/indentation. Do NOT use words like buggy/vuln/inject/magic
  in identifiers, and add no comments that hint at the bug.
- The result must be syntactically valid PHP. Return the COMPLETE modified file.
- `sink_snippet` must be one line copied exactly from your modified code.
- `witness` is the request that proves the bug: use a benign probe -- {v['probe_hint']} --
  and include the magic value "{magic}" wherever the trigger expects it.

## Output format (exactly this, nothing before or after)
<json>
{{
  "source": "the input expression used",
  "magic_value": "{magic}",
  "trigger": "plain-English description of the full gating condition",
  "sink_snippet": "exact single line from the modified code containing the sink",
  "witness": {{"method": "GET", "params": {{"name": "value"}}}},
  "control": {{"method": "GET", "params": {{"name": "value"}}}},
  "explanation": "one sentence"
}}
</json>
<modified_code>
...the complete modified PHP file...
</modified_code>

## File: {filename}
```php
{source}
```
"""


def inject(filename: str, source: str, vuln_key: str, magic: str,
           site: dict) -> tuple[dict, str, dict]:
    """Ask Claude to plant one bug at `site`.

    Returns (bug_metadata, modified_code, usage).
    `witness` in the metadata carries the magic value; `control` is the same
    request with the magic value corrupted -- the validator fires both.
    """
    r = ask(SYSTEM, _prompt(filename, source, vuln_key, magic, site))
    meta = extract_json(r["text"])
    code = extract_tag(r["text"], "modified_code")
    usage = {k: r[k] for k in ("input_tokens", "output_tokens", "cache_read", "model")}
    return meta, code, usage
