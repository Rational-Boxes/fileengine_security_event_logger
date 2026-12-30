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

"""The consumer's ack discipline, without Redis or Postgres.

``test_consumer_live.py`` covers this end to end but needs Redis + Postgres, so
on a machine without them nothing checked that poison is acked, that valid
messages are acked only after the write commits, or that a failed write leaves
them un-acked. A fake consumer group (pending list included) stands in.
"""
from __future__ import annotations

import uuid

from . import fuzz_util as fz
from .test_product_bugs_pinned import GOOD, _consumer, _FakeRedis, _payload


def _env(**kw):
    return {**GOOD, "event_id": str(uuid.uuid4()), **kw}


def test_poison_is_acked_and_counted_and_valid_rows_are_written(monkeypatch):
    written = []
    fr = _FakeRedis([("1-0", _payload({"garbage": True})), ("2-0", _payload(_env())),
                     ("3-0", {b"payload": b"not json"})])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 3
    assert c.dropped == 2 and c.written == 1 and len(written) == 1
    assert fr.pel == {}


def test_a_failed_write_acks_only_the_poison(monkeypatch):
    def boom(conn, rows, heads):
        raise RuntimeError("db down")
    fr = _FakeRedis([("1-0", _payload({"garbage": True})), ("2-0", _payload(_env()))])
    c, src = _consumer(monkeypatch, fr, boom)
    assert c.process(src) == 1
    assert c.written == 0
    assert list(fr.pel) == ["2-0"], "a row that was not committed must not be acked"


def test_an_empty_read_is_a_no_op(monkeypatch):
    fr = _FakeRedis([])
    c, src = _consumer(monkeypatch, fr, lambda *a: (_ for _ in ()).throw(AssertionError("wrote")))
    assert c.process(src) == 0


def test_fuzz_batches_ack_everything_once_when_the_writer_works(monkeypatch):
    """Random mixes of good, refused and non-dict JSON payloads (the shapes that
    reach the poison path cleanly). Property: every message is acked exactly
    once; written == the good ones, dropped == the rest."""
    salt = "consumer-batches"
    r = fz.rng(salt)
    for i in range(max(1, fz.iterations() // 4)):
        entries, good = [], 0
        for k in range(r.randint(0, 30)):
            roll = r.random()
            if roll < 0.5:
                env, good = _env(actor=fz.text(r, 20) or "a"), good + 1
            elif roll < 0.7:
                env = _env(category=r.choice(["", "nope", None, 7]))
            elif roll < 0.85:
                env = r.choice([[], [1], "str", 5, None, {}])
            else:
                env = _env(event_id=r.choice(["", "x", "../..", "1" * 100_000]))
            entries.append((f"{k}-0", _payload(env)))
        msg = fz.where(salt, i, len(entries))
        written = []
        fr = _FakeRedis(entries)
        c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
        total = 0
        for _ in range(4):           # read_count is 10
            total += c.process(src)
        assert total == len(entries), msg
        assert len(written) == good == c.written, msg
        assert c.dropped == len(entries) - good, msg
        assert fr.pel == {} and fr.new == [], msg
