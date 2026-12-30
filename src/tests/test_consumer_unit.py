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

import json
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


# ── Pending-entry retry + dead-letter (BUG-A6, fixed) ──────────────────────

class _HealthyConn:
    """A connection that answers SELECT 1: the database is up, so a failed
    single-row write is that row's fault."""
    closed = False

    def cursor(self):
        conn = self

        class _Cur:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql):
                if not conn.up:
                    raise OSError("connection refused")

            def fetchone(self):
                return (1,)
        return _Cur()

    up = True

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        self.closed = True


def _healthy(c, up=True):
    _HealthyConn.up = up
    c._connect = _HealthyConn


def test_a_row_that_keeps_failing_is_dead_lettered_and_does_not_block_its_neighbours(
        monkeypatch):
    bad_id = str(uuid.uuid4())
    written = []

    def write(conn, rows, heads):
        if any(r.event_id == bad_id for r in rows):
            raise ValueError("value too long for type character varying(32)")
        written.extend(r.event_id for r in rows)

    good = _env()
    fr = _FakeRedis([("1-0", _payload(_env(event_id=bad_id))), ("2-0", _payload(good))])
    c, src = _consumer(monkeypatch, fr, write)
    _healthy(c)
    limit = c.config.max_write_attempts
    for _ in range(limit + 2):
        c.process(src)
    # The neighbour was written on the FIRST retry, not after the bad row gave up.
    assert written == [good["event_id"]]
    assert fr.pel == {}
    dead = fr.streams["s:dead"]
    assert [d["source_id"] for d in dead] == ["1-0"]
    assert dead[0]["attempts"] == str(limit) and "varying(32)" in dead[0]["reason"]
    assert json.loads(dead[0]["payload"])["event_id"] == bad_id
    assert c.dropped == 1 and c._attempts == {}


def test_a_database_outage_counts_no_attempts_and_diverts_nothing(monkeypatch):
    def down(conn, rows, heads):
        raise OSError("server closed the connection unexpectedly")
    fr = _FakeRedis([("1-0", _payload(_env()))])
    c, src = _consumer(monkeypatch, fr, down)
    _healthy(c, up=False)
    for _ in range(c.config.max_write_attempts * 3):
        c.process(src)
    assert list(fr.pel) == ["1-0"], "an outage must leave the event pending"
    assert "s:dead" not in fr.streams and c._attempts == {}
    assert c._failed, "run_forever must back off, not spin"


def test_a_failing_core_drain_counts_no_attempts(monkeypatch):
    class _CoreDown:
        def drain(self, conn, tenant, heads, asserted_seq=None):
            raise RuntimeError("core unreachable")
    fr = _FakeRedis([("1-0", _payload(_env()))])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: None)
    _healthy(c)
    c._puller = _CoreDown()
    for _ in range(c.config.max_write_attempts * 3):
        c.process(src)
    assert list(fr.pel) == ["1-0"] and "s:dead" not in fr.streams


def test_entries_stranded_by_a_previous_run_are_replayed_at_start(monkeypatch):
    """A crash after delivery and before ack leaves entries in this consumer's
    PEL; a fresh consumer must pick them up before anything new."""
    written = []
    stranded = _env()
    fr = _FakeRedis([("2-0", _payload(_env()))])
    fr.pel["1-0"] = _payload(stranded)
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 1
    assert [r.event_id for r in written] == [stranded["event_id"]]
    assert fr.calls[0] == "0", "the first read must be the pending list"
    c.process(src)
    assert len(written) == 2 and fr.pel == {}


def test_idle_entries_of_another_consumer_are_claimed(monkeypatch):
    written = []
    orphan = _env()
    fr = _FakeRedis([])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    c.process(src)                       # startup: nothing pending, nothing to claim
    fr.pel["9-0"] = _payload(orphan)     # left by a writer that died
    fr.claimable = ["9-0"]
    c._next_claim = 0.0                  # the claim interval has elapsed
    assert c.process(src) == 1
    assert [r.event_id for r in written] == [orphan["event_id"]] and fr.pel == {}
    assert ("claim", c.config.claim_min_idle_ms) in fr.calls


def test_a_dead_letter_write_that_fails_leaves_the_entry_pending(monkeypatch):
    fr = _FakeRedis([("1-0", _payload({"garbage": True}))])

    def xadd_down(*a, **k):
        raise ConnectionError("redis gone")
    fr.xadd = xadd_down
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: None)
    assert c.process(src) == 0
    assert list(fr.pel) == ["1-0"], "never ack what was not diverted"
    assert c.dropped == 0 and c._replay


def test_a_trimmed_pending_entry_is_recorded_as_lost(monkeypatch):
    fr = _FakeRedis([])
    fr.pel["1-0"] = None                 # XREADGROUP 0 returns [id, nil] once trimmed
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: None)
    assert c.process(src) == 1
    assert fr.pel == {}
    assert "trimmed" in fr.streams["s:dead"][0]["reason"]


def test_a_parser_crash_is_diverted_not_fatal_to_the_batch(monkeypatch):
    """Defence in depth for BUG-A1/A2: any exception from parse_envelope, not
    only InvalidEnvelope, makes that one entry poison."""
    from audit_service import consumer as consumer_mod
    real = consumer_mod.parse_envelope
    boom_id = str(uuid.uuid4())

    def parse(env):
        if env.get("event_id") == boom_id:
            raise RuntimeError("parser bug")
        return real(env)
    monkeypatch.setattr(consumer_mod, "parse_envelope", parse)
    written = []
    fr = _FakeRedis([("1-0", _payload(_env(event_id=boom_id))), ("2-0", _payload(_env()))])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 2
    assert len(written) == 1 and fr.pel == {}
    assert "parser bug" in fr.streams["s:dead"][0]["reason"]
