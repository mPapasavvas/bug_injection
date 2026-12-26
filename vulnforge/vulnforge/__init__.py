"""vulnforge - multi-app, multi-language LAVA-style ground-truth bug injection.

Two agents (injector + evaluator) plant and vet gated, ground-truth-labelled
vulnerabilities across a folder of web apps in several languages. Site selection
is static (no app is run); the LLM provider is swappable via OpenCode.

See DESIGN.md for the full rationale and how this extends the single-file and
WordPress generations in the repo root.
"""

__version__ = "0.1.0"
