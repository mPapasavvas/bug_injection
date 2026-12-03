"""
config.py - Shared configuration for the Claude-powered bug injector.

Everything that the original webfuzz/bug_injection project hard-coded in
`bug_templates/templates.js` and `global.php` lives here instead as a small,
declarative table. Adding a new vulnerability class is a matter of adding one
entry to VULN_CLASSES -- the analyzer and injector prompts read from it, so no
new template function has to be written by hand.
"""

from __future__ import annotations

# The model every stage talks to. Opus 4.8 is the most capable Claude model and
# is well suited to the semantic code reasoning the analyzer/injector need.
MODEL = "claude-opus-4-8"

# Streaming is used everywhere (long inputs = whole source files, long outputs =
# whole modified files), so these ceilings are safe to keep high.
MAX_TOKENS = 32000

# A LAVA-style bug has three parts the model must always produce:
#   SOURCE  -> attacker-controlled request input already in scope
#   TRIGGER -> an input-derived value compared to a seeded MAGIC constant
#   SINK    -> the vulnerable operation, reachable only through the trigger
# For every input WITHOUT the magic value, behaviour must be byte-identical to
# the original program. That "only fires on the magic value" property is what
# makes the injected bug a reproducible ground-truth label.
VULN_CLASSES = {
    "xss": {
        "name": "reflected cross-site scripting",
        "cwe": "CWE-79",
        "sink_hint": (
            "attacker-controlled data echoed/printed into the HTML response "
            "without htmlspecialchars/htmlentities or any other escaping"
        ),
        "safe_twin": "an echo that IS escaped (htmlspecialchars/esc_html/...)",
        "probe_hint": "a harmless tag such as <i>zq7</i> as the reflected value",
        "witness_effect": "the probe tag appears unescaped in the HTML response",
    },
    "sqli": {
        "name": "SQL injection",
        "cwe": "CWE-89",
        "sink_hint": (
            "attacker-controlled data concatenated/interpolated into a SQL "
            "query string that is executed, without prepared statements"
        ),
        "safe_twin": "a query built with a prepared statement / $wpdb->prepare",
        "probe_hint": "a single quote character (it should break query syntax)",
        "witness_effect": "a SQL syntax error (or changed result set) appears",
    },
    "lfi": {
        "name": "local file inclusion",
        "cwe": "CWE-98",
        "sink_hint": (
            "attacker-controlled data passed to include/require/fopen without "
            "path normalisation or an allow-list"
        ),
        "safe_twin": "an include that uses a fixed allow-list / basename()",
        "probe_hint": "a traversal path such as ../../../../etc/passwd",
        "witness_effect": "contents of the target file leak into the response",
    },
}

# Static-additivity guard: the injection must be additive. If the model rewrites
# or deletes more than this many original lines, the result is rejected and fed
# back for another attempt. (The original tool could only ever append, so it was
# additive by construction; we enforce the same discipline on the LLM.)
MAX_REMOVED_LINES = 12

# Seeded magic values keep runs reproducible, exactly like the original's
# randomString() -- but seeded, so a thesis run can be replayed byte-for-byte.
MAGIC_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
MAGIC_LEN = 4
