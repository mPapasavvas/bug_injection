"""php.py - PHP language pack.

Patterns are lifted directly from the repo's ``wa_sites.py`` and
``config.VULN_CLASSES`` so PHP behaviour matches the existing tools exactly.
Lint is ``php -l``.
"""

from __future__ import annotations

import re

from . import LanguagePack, register

register(LanguagePack(
    name="php",
    extensions={".php", ".phtml"},
    skip_re=re.compile(
        r"(/tests?/|/vendor/|\.min\.|/node_modules/|certificates|class-pop3|class-smtp)"),
    # $_GET/$_POST/$_REQUEST/$_COOKIE, plus common WP accessors (from wa_sites.py).
    source_re=re.compile(
        r"\$_(GET|POST|REQUEST|COOKIE)\b|wp_unslash|sanitize_text_field|"
        r"get_query_var|->get_param\("),
    safe_twins={
        "xss": re.compile(
            r"\b(esc_html|esc_attr|esc_url|esc_textarea|htmlspecialchars|htmlentities)\s*\("),
        "sqli": re.compile(r"->prepare\s*\(|\bmysqli_real_escape_string\s*\("),
        "lfi": re.compile(r"\bbasename\s*\(|\brealpath\s*\(|require(_once)?\s*\(\s*__DIR__"),
    },
    sink_hints={
        "xss": ("attacker-controlled data echoed/printed into the HTML response "
                "without htmlspecialchars/htmlentities/esc_* escaping"),
        "sqli": ("attacker-controlled data concatenated/interpolated into a SQL "
                 "query string that is executed, without a prepared statement"),
        "lfi": ("attacker-controlled data passed to include/require/fopen without "
                "path normalisation or an allow-list"),
    },
    twin_hints={
        "xss": "an echo that IS escaped (htmlspecialchars/esc_html/...)",
        "sqli": "a query built with a prepared statement ($wpdb->prepare / PDO)",
        "lfi": "an include/require using a fixed allow-list or basename()",
    },
    lint_cmd=["php", "-l", "{file}"],
))
