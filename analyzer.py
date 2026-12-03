"""
analyzer.py - "Where should a bug go?" -- the Claude replacement for the original
static-analysis stage.

Original tooling this replaces
------------------------------
  * v1/src/static_analysis.php + global.php: an AST walk (nikic/php-parser) that
    tracked which variables derive from $_GET/$_POST/$_REQUEST, recorded control-
    flow depth, and declared the deepest nesting the "best" place for a bug.
  * v2/node/src/utils.js findInputs(): scraped <form> inputs to know what request
    parameters exist.

Why an LLM does this better
---------------------------
  * The AST taint pass is intraprocedural and syntactic: it misses data that
    flows through helper functions, arrays, superglobal aliases, or framework
    accessors, and it has no idea which echoes are ALREADY escaped
    (htmlspecialchars), so it happily proposes "sinks" that are actually safe.
  * "Deepest control-flow nesting" is a proxy for "hard to reach"; it does not
    reflect whether a real HTTP request can get there at all.
  * Claude reads the file semantically: it finds genuine request-derived data,
    the real sink for each vuln class, and -- crucially -- a nearby "safe twin"
    (an already-escaped echo / a prepared query) next to which an injected unsafe
    sibling looks native and is guaranteed reachable.

Output: a ranked list of injection SITES (JSON), each with the source expression,
the anchor line to inject near, the safe twin, a reachability note, and a
suggested witness request. The injector consumes one site at a time.
"""

from __future__ import annotations

from config import VULN_CLASSES
from claude_client import ask, extract_json

SYSTEM = (
    "You are a program-analysis tool used in academic security research for "
    "building benchmarks that score web-vulnerability scanners and fuzzers "
    "(in the spirit of the LAVA bug-injection system). You read deliberately-"
    "vulnerable PHP test corpora and locate the best places to plant controlled, "
    "ground-truth bugs. The modified applications only ever run in isolated lab "
    "containers. Answer precisely and only in the requested format."
)


def _prompt(filename: str, source: str, vuln_key: str, max_sites: int,
            coverage: list[int] | None) -> str:
    v = VULN_CLASSES[vuln_key]
    numbered = "\n".join(f"{i+1:>4}  {line}"
                         for i, line in enumerate(source.splitlines()))
    cov_note = ""
    if coverage:
        cov_note = (
            "\n## Coverage hint\n"
            "These 1-based line numbers were observed EXECUTING under a normal "
            f"request, so prefer injection sites on or adjacent to them:\n{sorted(coverage)}\n"
        )
    return f"""Find up to {max_sites} high-value injection SITES for {v['name']} ({v['cwe']}) in the PHP file below.

## What makes a good site
A site is where a LAVA-style bug can be planted so that it is:
1. REACHABLE  -- a normal HTTP request to this file can actually run the line.
2. NATIVE     -- there is a "safe twin" right here ({v['safe_twin']}), so an
                 injected unsafe sibling blends in instead of looking bolted on.
3. SOURCED    -- attacker-controlled input ($_GET/$_POST/$_COOKIE/$_REQUEST, or
                 a variable already derived from one) is in scope at this line.
The eventual sink will be: {v['sink_hint']}.

Do NOT propose a site where the existing data is already safely escaped/prepared
UNLESS the escaped call is the safe twin you want to sit the unsafe sibling beside.
Reason about real reachability, not merely how deeply nested the code is.
{cov_note}
## Output format (exactly this, nothing else)
<json>
{{
  "sites": [
    {{
      "rank": 1,
      "anchor_line": <1-based line number to inject at or just after>,
      "source": "the request input expression in scope, e.g. $_GET['q']",
      "safe_twin": "the existing escaped/prepared line this bug will sit beside, or null",
      "reachability": "one sentence: the request that reaches this line",
      "suggested_witness": {{"method": "GET", "params": {{"name": "value"}}}},
      "rationale": "one sentence on why this is a strong site"
    }}
  ]
}}
</json>

## File: {filename}
```php
{numbered}
```
"""


def find_sites(filename: str, source: str, vuln_key: str, *,
               max_sites: int = 5, coverage: list[int] | None = None) -> tuple[list[dict], dict]:
    """Ask Claude for ranked injection sites. Returns (sites, usage)."""
    r = ask(SYSTEM, _prompt(filename, source, vuln_key, max_sites, coverage))
    data = extract_json(r["text"])
    sites = data.get("sites", []) if isinstance(data, dict) else []
    usage = {k: r[k] for k in ("input_tokens", "output_tokens", "cache_read", "model")}
    return sites, usage
