"""
magic.py - Seeded generation of "magic" trigger constants.

In the original tool (utils.js -> randomString, bug_injection.php ->
generateRandomString) the magic value was random and therefore unreproducible.
Here it is derived deterministically from (seed, filename, bug index), so a whole
injection campaign can be replayed exactly -- important for a benchmark whose
whole point is reproducible ground truth.
"""

from __future__ import annotations

import random

from config import MAGIC_ALPHABET, MAGIC_LEN


def make_magics(seed: int, filename: str, n: int, source: str) -> list[str]:
    """Return n distinct magic strings that do not already occur in `source`.

    Avoiding collisions with existing source text matters: the validator checks
    that the magic value appears only on injected lines, so a magic that was
    already present would defeat that check.
    """
    rng = random.Random(f"{seed}:{filename}")
    magics: list[str] = []
    while len(magics) < n:
        m = "".join(rng.choice(MAGIC_ALPHABET) for _ in range(MAGIC_LEN))
        if m not in source and m not in magics:
            magics.append(m)
    return magics
