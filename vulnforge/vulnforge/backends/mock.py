"""mock.py - no-model backend, for testing the plumbing end-to-end.

Like the existing tools' ``--mock``: the injector plants a trivial gated echo and
the evaluator accepts. It never calls ``ask`` (the orchestrator takes a local
path when ``backend.is_mock``), and it opts out of the site-ranking confirm pass.
"""

from __future__ import annotations

from .base import Backend


class MockBackend(Backend):
    name = "mock"
    is_mock = True
    can_rank = False

    def ask(self, system: str, user: str) -> str:  # pragma: no cover
        raise RuntimeError("mock backend performs no model calls")
