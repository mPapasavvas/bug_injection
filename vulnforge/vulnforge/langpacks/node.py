"""node.py - Node.js language pack (Express style web apps).

Lint is ``node --check`` (parse only, no execution).
"""

from __future__ import annotations

import re

from . import LanguagePack, register

register(LanguagePack(
    name="node",
    extensions={".js", ".mjs", ".cjs", ".ts"},
    skip_re=re.compile(
        r"(/tests?/|\.test\.|\.spec\.|/node_modules/|/dist/|/build/|\.min\.|/coverage/)"),
    # Express: req.query/body/params/cookies/headers.
    source_re=re.compile(
        r"\breq\.(query|body|params|cookies|headers)\b|request\.(query|body|params)\b"),
    safe_twins={
        # escaping helpers / templating that autoescapes / res.render.
        "xss": re.compile(
            r"\b(escapeHtml|escape|he\.encode|res\.render|sanitizeHtml)\s*\("),
        # parameterised queries: db.query(sql, params) / ? or $1 placeholders.
        "sqli": re.compile(
            r"\.query\s*\([^)]*,\s*[\[\(]|\.execute\s*\([^)]*,\s*[\[\(]|\$\d+\b|\?\s*[,)]"),
        # safe file access: path.join(__dirname, ...) / res.sendFile with root.
        "lfi": re.compile(
            r"path\.join\s*\(\s*__dirname|res\.sendFile\s*\(|path\.resolve\s*\("),
    },
    sink_hints={
        "xss": ("attacker-controlled data written into the HTML response via "
                "res.send/res.write or an unescaped template interpolation"),
        "sqli": ("attacker-controlled data concatenated or template-literal "
                 "interpolated into a SQL string passed to .query() without placeholders"),
        "lfi": ("attacker-controlled path passed to fs.readFile/res.sendFile/require "
                "without normalisation or a root allow-list"),
    },
    twin_hints={
        "xss": "an escaping helper (escapeHtml/he.encode) or an autoescaped res.render",
        "sqli": "a parameterised query: db.query(sql, [params]) with ?/$1 placeholders",
        "lfi": "res.sendFile(name, {root}) or path.join(__dirname, name) under a base",
    },
    lint_cmd=["node", "--check", "{file}"],
))
