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

"""Product bugs found by the 2026-12-30 hardening pass.

They were pinned as ``xfail(strict=True)`` and are fixed on
fix/hardening-findings; each pin is now an ordinary regression test asserting
the correct behaviour. See TESTING_REPORT.md ("Resolved").
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid

import pytest

from audit_service.config import Config
from audit_service.consumer import AuditConsumer, RedisAuditSource
from audit_service.envelope import InvalidEnvelope, parse_envelope

GOOD = {
    "event_id": "11111111-1111-1111-1111-111111111111",
    "ts": "2026-07-10T12:00:00Z",
    "tenant": "acme",
    "category": "access",
    "action": "read",
    "outcome": "ok",
    "actor": "alice",
}


# ── BUG-A1 / A2: malformed envelopes escaped the poison path ───────────────
# consumer.process() caught only InvalidEnvelope; any other exception aborted
# the cycle before ANY message of the batch was acked (and, with BUG-A6, the
# batch was never seen again).

@pytest.mark.parametrize("field", ["category", "outcome", "target_type"])
def test_unhashable_code_field_is_a_poison_message(field):
    with pytest.raises(InvalidEnvelope):
        parse_envelope({**GOOD, field: ["auth"]})


@pytest.mark.parametrize("ts", [1e20, -1e20, 2 ** 63, float("nan"), float("inf")])
def test_out_of_range_numeric_ts_is_a_poison_message(ts):
    with pytest.raises(InvalidEnvelope):
        parse_envelope({**GOOD, "ts": ts})


# ── BUG-A3 / A4: rows the parser accepted that Postgres cannot store ───────

def test_nan_in_detail_is_refused_at_parse():
    with pytest.raises(InvalidEnvelope):
        parse_envelope({**GOOD, "detail": {"x": float("nan")}})


@pytest.mark.parametrize("field", ["actor", "action", "source_iface", "target_uid"])
def test_nul_byte_never_reaches_the_writer(field):
    try:
        row = parse_envelope({**GOOD, field: "a\x00b"})
    except InvalidEnvelope:
        return
    assert "\x00" not in (getattr(row, field) or "")


# ── BUG-A5: the accountability path did not bound column widths ────────────

def test_core_record_mapping_fits_the_audit_log_columns():
    from audit_service.puller import _to_audit_row
    from .test_accountability import make_record
    rec = make_record(source_iface="cli:e2e_1790112576", source_addr="a" * 80,
                      target_uid="u" * 80)
    row = _to_audit_row(rec, "acme")
    assert len(row.source_iface) <= 16
    assert len(row.source_addr) <= 64
    assert len(row.target_uid) <= 64


# ── BUG-A6 / A7: the consumer lost messages ────────────────────────────────

class _FakeRedis:
    """Enough of a consumer group: '>' delivers new entries into the pending
    list (PEL); '0' re-reads the PEL; XACK removes from it; XAUTOCLAIM hands
    back whatever the test put in ``claimable`` (idle time is not modelled);
    XADD appends to ``streams``."""

    def __init__(self, entries):
        self.new = list(entries)     # [(id, {b"payload": bytes})]
        self.pel = {}
        self.calls = []
        self.claimable = []          # ids XAUTOCLAIM returns (must be in the PEL)
        self.streams = {}            # name -> [fields] written by XADD

    def xautoclaim(self, stream, group, consumer, min_idle_time, start_id="0-0", count=None):
        self.calls.append(("claim", min_idle_time))
        ids, self.claimable = self.claimable[:count], self.claimable[count:]
        return [b"0-0", [(m.encode(), self.pel[m]) for m in ids if m in self.pel], []]

    def xadd(self, stream, fields):
        self.streams.setdefault(stream, []).append(dict(fields))
        return f"{len(self.streams[stream])}-0".encode()

    def xreadgroup(self, group, consumer, streams, count=None, block=None):
        (stream, start), = streams.items()
        self.calls.append(start)
        if start == ">":
            batch, self.new = self.new[:count], self.new[count:]
            for mid, f in batch:
                self.pel[mid] = f
        else:
            batch = list(self.pel.items())[:count]
        return [(stream.encode(), [(m.encode(), f) for m, f in batch])] if batch else []

    def xack(self, stream, group, *ids):
        for i in ids:
            self.pel.pop(i, None)
        return len(ids)

    def xgroup_create(self, *a, **k):
        return True


class _NoCore:
    def drain(self, conn, tenant, heads, asserted_seq=None):
        return 0


class _Conn:
    closed = False

    def commit(self):
        pass

    def close(self):
        self.closed = True


def _consumer(monkeypatch, fake_redis, write):
    cfg = Config()
    cfg.audit_stream, cfg.audit_group, cfg.read_count, cfg.read_block_ms = "s", "g", 10, 1
    cfg.dead_letter_stream = "s:dead"
    monkeypatch.setattr("audit_service.consumer.write_batch", write)
    source = RedisAuditSource(cfg)
    monkeypatch.setattr(source, "_client", lambda: fake_redis)
    c = AuditConsumer(cfg, connect_fn=_Conn, puller=_NoCore())
    monkeypatch.setattr(c._cursors, "ensure_schema", lambda conn: None)
    return c, source


def _payload(env):
    return {b"payload": json.dumps(env).encode()}


def test_harness_models_the_happy_path(monkeypatch):
    """Guard for the pins below: with a writer that works, the fake source and
    consumer write and ack everything — so a pin that fails is the product."""
    written = []
    fr = _FakeRedis([("1-0", _payload(GOOD)),
                     ("2-0", _payload({**GOOD, "event_id": str(uuid.uuid4())}))])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 2
    assert len(written) == 2 and fr.pel == {}


def test_a_failed_write_is_retried_on_a_later_cycle(monkeypatch):
    written, attempts = [], []

    def flaky(conn, rows, heads):
        attempts.append(len(rows))
        if len(attempts) == 1:
            raise RuntimeError("transient DB failure")
        written.extend(rows)

    fr = _FakeRedis([("1-0", _payload(GOOD))])
    c, src = _consumer(monkeypatch, fr, flaky)
    for _ in range(3):
        c.process(src)
    assert [r.event_id for r in written] == [GOOD["event_id"]]
    assert fr.pel == {}


def test_one_malformed_envelope_does_not_take_the_batch_with_it(monkeypatch):
    written = []
    bad = _payload({**GOOD, "event_id": str(uuid.uuid4()), "category": ["auth"]})
    fr = _FakeRedis([("1-0", _payload(GOOD)),
                     ("2-0", bad),
                     ("3-0", _payload({**GOOD, "event_id": str(uuid.uuid4())}))])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 3          # must not raise: handled per entry
    assert len(written) == 2
    assert fr.pel == {}
    # The bad one is diverted, not dropped: its exact bytes are kept.
    dead = fr.streams["s:dead"]
    assert [d["source_id"] for d in dead] == ["2-0"]
    assert dead[0]["payload"] == bad[b"payload"]
    assert "unknown category" in dead[0]["reason"] and dead[0]["attempts"] == "1"


def test_non_utf8_payload_is_poison_not_a_read_failure():
    assert RedisAuditSource._parse({b"payload": b"\xff\xfe{"}) == {}


def test_non_utf8_payload_in_a_batch_is_diverted_with_its_raw_bytes(monkeypatch):
    written = []
    fr = _FakeRedis([("1-0", {b"payload": b"\xff\xfe{"}), ("2-0", _payload(GOOD))])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 2
    assert len(written) == 1 and fr.pel == {}
    assert fr.streams["s:dead"][0]["payload"] == b"\xff\xfe{"


# ── BUG-A8: signed tokens with malformed claims ────────────────────────────

SECRET = "pin-secret"


def _sign(payload) -> str:
    b = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    h, p = b({"alg": "HS256", "typ": "JWT"}), b(payload)
    sig = hmac.new(SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()


def test_a_nan_exp_is_not_a_token_that_never_expires():
    from audit_service.auth import AuthError, verify_jwt
    with pytest.raises(AuthError):
        verify_jwt(_sign({"sub": "a", "exp": "nan", "roles": {"acme": ["administrators"]}}),
                   SECRET)


@pytest.mark.parametrize("payload", [{"exp": "abc"}, {"exp": []}, [1, 2],
                                     {"roles": {"acme": 5}}])
def test_malformed_signed_claims_are_auth_errors(payload):
    from audit_service.auth import AuthError, verify_jwt
    with pytest.raises(AuthError):
        verify_jwt(_sign(payload), SECRET)


def test_a_past_numeric_exp_still_expires():
    """Control for BUG-A8: the numeric case is handled."""
    from audit_service.auth import AuthError, verify_jwt
    with pytest.raises(AuthError, match="expired"):
        verify_jwt(_sign({"sub": "a", "exp": time.time() - 3600}), SECRET)
