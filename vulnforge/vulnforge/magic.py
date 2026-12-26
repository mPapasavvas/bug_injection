"""magic.py - seeded, collision-free magic trigger constants.

Lifted from the repo's ``magic.py`` / ``llm_bug_injection.make_magics``: a magic
value is derived deterministically from (seed, key, index) so a whole injection
campaign replays exactly. Avoiding collisions with text already in the source
matters, because the validator checks that the magic value appears *only* on
injected lines -- a magic that already occurred would defeat that check.
"""

from __future__ import annotations

import random

from .config import MAGIC_ALPHABET, MAGIC_LEN


def make_magics(seed: int, key: str, n: int, source: str,
                length: int = MAGIC_LEN) -> list[str]:
    """Return ``n`` distinct magic strings absent from ``source``.

    ``key`` scopes the stream (e.g. "app::file") so different files in one run get
    independent, still-reproducible magics.
    """
    rng = random.Random(f"{seed}:{key}")
    magics: list[str] = []
    while len(magics) < n:
        m = "".join(rng.choice(MAGIC_ALPHABET) for _ in range(length))
        if m not in source and m not in magics:
            magics.append(m)
    return magics
