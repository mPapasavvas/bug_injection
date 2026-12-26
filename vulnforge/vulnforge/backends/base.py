"""base.py - the Backend interface."""

from __future__ import annotations


class Backend:
    name: str = "base"
    is_mock: bool = False
    # whether this backend can be used for the optional site-ranking confirm pass
    can_rank: bool = True

    def ask(self, system: str, user: str) -> str:
        """Send one request, return the model's text answer."""
        raise NotImplementedError

    def describe(self) -> dict:
        return {"backend": self.name}
