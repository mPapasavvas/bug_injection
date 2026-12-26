"""python.py - Python language pack (Flask / Django style web apps).

Lint is ``python -m py_compile`` (syntax check without importing/running).
"""

from __future__ import annotations

import re

from . import LanguagePack, register

register(LanguagePack(
    name="python",
    extensions={".py"},
    skip_re=re.compile(
        r"(/tests?/|/test_|_test\.py|/migrations/|/venv/|/\.venv/|/site-packages/|"
        r"/__pycache__/|setup\.py|conftest\.py)"),
    # Flask: request.args/form/values/cookies/data; Django: request.GET/POST.
    source_re=re.compile(
        r"request\.(args|form|values|cookies|data|json|GET|POST)\b|"
        r"\bflask\.request\b|->get_param\("),
    safe_twins={
        # Jinja autoescapes by default; explicit escape calls / render_template are
        # the safe twin for reflected output.
        "xss": re.compile(
            r"\b(escape|markupsafe\.escape|flask\.escape|render_template)\s*\(|"
            r"\|\s*e\b|\|\s*escape\b"),
        # parameterised DB-API: execute(sql, params) / SQLAlchemy text() binds.
        "sqli": re.compile(
            r"\.execute(many)?\s*\([^)]*,\s*[\(\[\{]|\btext\s*\(|\.params\s*\(|\.bindparams\s*\("),
        # safe file access: send_from_directory / os.path.join with a base dir.
        "lfi": re.compile(
            r"\bsend_from_directory\s*\(|os\.path\.join\s*\(|secure_filename\s*\("),
    },
    sink_hints={
        "xss": ("attacker-controlled data written into the HTML response via an "
                "unescaped Markup()/|safe/direct string, bypassing autoescaping"),
        "sqli": ("attacker-controlled data concatenated or f-string-interpolated "
                 "into a SQL string passed to .execute() without bound parameters"),
        "lfi": ("attacker-controlled path passed to open()/send_file() without "
                "normalisation or a directory allow-list"),
    },
    twin_hints={
        "xss": "an autoescaped template render / explicit escape()/Markup.escape",
        "sqli": "a parameterised query: cursor.execute(sql, params) / text(...).bindparams",
        "lfi": "send_from_directory(base, name) or os.path.join under a fixed base",
    },
    lint_cmd=["python3", "-m", "py_compile", "{file}"],
))
