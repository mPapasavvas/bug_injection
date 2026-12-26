"""config.py - central, language-agnostic configuration.

The vulnerability *classes* live here (name, CWE, the benign probe, the visible
effect). The language-specific *how* -- which calls are safe twins, how request
input is read, how to lint -- lives in the language packs (``langpacks/``), so a
new language is one pack and a new vuln class is one entry here. This mirrors the
existing ``config.VULN_CLASSES`` table but drops the PHP-only wording from the
shared fields.
"""

from __future__ import annotations

# The three classes we start with (XSS / SQLi / LFI), exactly as the existing
# tools. ``sink_hint`` and ``safe_twin`` descriptions are filled per language by
# the language pack; the pieces here are language-independent.
VULN_CLASSES: dict[str, dict] = {
    "xss": {
        "name": "reflected cross-site scripting",
        "cwe": "CWE-79",
        "probe": "<i>zq7</i>",
        "probe_hint": "a harmless HTML tag such as <i>zq7</i> as the reflected value",
        "witness_effect": "the probe tag appears unescaped in the response body",
    },
    "sqli": {
        "name": "SQL injection",
        "cwe": "CWE-89",
        "probe": "'",
        "probe_hint": "a single quote character (it should break the query syntax)",
        "witness_effect": "a SQL syntax error or a changed result set appears",
    },
    "lfi": {
        "name": "local file inclusion",
        "cwe": "CWE-98",
        "probe": "../../../../etc/passwd",
        "probe_hint": "a traversal path such as ../../../../etc/passwd",
        "witness_effect": "contents of the target file leak into the response",
    },
}

# Seeded magic trigger values -- reproducible, so a campaign replays byte-for-byte.
MAGIC_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
MAGIC_LEN = 4

# Static-additivity guard (same discipline the existing validator enforces): the
# injection must be additive, so reject if more than this many original lines are
# removed or changed.
MAX_REMOVED_LINES = 12

# Feedback loop: how many injector<->evaluator rounds before a site is abandoned.
MAX_ROUNDS = 3

# Default LLM routing. Provider/model are resolved by the backend; these are the
# fallbacks when the CLI passes nothing. Kept provider-neutral on purpose -- the
# thesis point is that no stage is hardwired to one vendor.
DEFAULT_BACKEND = "opencode"
DEFAULT_OPENCODE_MODEL = "anthropic/claude-sonnet-5-5"
