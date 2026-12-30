# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""Seeded, bounded random-input helpers for the fuzz tests (no dependencies).

``FUZZ_ITERATIONS`` (default 200) bounds every loop; ``FUZZ_SEED`` (default
20261230) seeds every generator. Each fuzz test puts the seed and the iteration
index in its failure message, so a failure is reproduced by re-running with the
same ``FUZZ_SEED`` (and ``FUZZ_ITERATIONS`` at least the failing index + 1).

The generators deliberately mix in out-of-range values: negative numbers, zero,
max+1, 2**63 / 2**64, NaN / Infinity, empty strings, 100k-character strings, NUL
bytes, lone surrogates, path traversal, wrong types, deep nesting, homoglyphs.
"""
from __future__ import annotations

import os
import random

DEFAULT_SEED = 20261230


def iterations(default: int = 200) -> int:
    try:
        n = int(os.environ.get("FUZZ_ITERATIONS", default))
    except ValueError:
        n = default
    return max(1, n)


def seed() -> int:
    try:
        return int(os.environ.get("FUZZ_SEED", DEFAULT_SEED))
    except ValueError:
        return DEFAULT_SEED


def rng(salt: str) -> random.Random:
    """One generator per test, so adding a test never reshuffles another's inputs."""
    return random.Random(f"{seed()}:{salt}")


def where(salt: str, i: int, value) -> str:
    """A reproducible failure message."""
    r = repr(value)
    if len(r) > 300:
        r = r[:300] + f"...<{len(r)} chars>"
    return f"[{salt} FUZZ_SEED={seed()} iteration={i}] input={r}"


# ── out-of-range building blocks ───────────────────────────────────────────

HUGE_INTS = [0, -1, 1, -(2 ** 31), 2 ** 31, 2 ** 31 - 1, 2 ** 32, 2 ** 53 + 1, 2 ** 63 - 1,
             2 ** 63, 2 ** 64, -(2 ** 63), -(2 ** 64), 10 ** 30]
BAD_FLOATS = [float("nan"), float("inf"), float("-inf"), -0.0, 1e308, -1e308, 5e-324]

NASTY_STRINGS = [
    "", " ", "\t\n", "\x00", "a\x00b", "\ud800", "x\udfffy",          # NUL, lone surrogates
    "../../etc/passwd", "/etc/passwd", "%2e%2e%2f%2e%2e", "..\\..\\win",  # traversal
    "аdmin", "ＡＤＭＩＮ", "admin​", "Ａ",                    # homoglyphs, zero-width
    "'; DROP TABLE audit_log; --", "*)(uid=*", "${jndi:ldap://x}",       # injection shapes
    "‮txt.exe", "é", "😀" * 10, "\r\n\r\n",
]


def long_string(r: random.Random) -> str:
    return r.choice("ab\x00é") * r.choice([65, 256, 1025, 100_000])


def text(r: random.Random, max_len: int = 40) -> str:
    alphabet = "abcXYZ019_-.:@/ \x00éа\ud83d"
    return "".join(r.choice(alphabet) for _ in range(r.randint(0, max_len)))


def deep(r: random.Random, depth: int | None = None):
    depth = depth if depth is not None else r.choice([5, 50, 500])
    v: object = "leaf"
    for _ in range(depth):
        v = [v] if r.random() < 0.5 else {"k": v}
    return v


def wrong_type(r: random.Random):
    return r.choice([None, [], ["x"], {}, {"a": 1}, True, False, 0, -1, 1.5,
                     r.choice(HUGE_INTS), r.choice(BAD_FLOATS), b"bytes", deep(r, 3)])


def nasty_value(r: random.Random):
    """Any one hostile scalar or structure."""
    k = r.randrange(6)
    if k == 0:
        return r.choice(NASTY_STRINGS)
    if k == 1:
        return long_string(r)
    if k == 2:
        return r.choice(HUGE_INTS)
    if k == 3:
        return r.choice(BAD_FLOATS)
    if k == 4:
        return wrong_type(r)
    return text(r)
