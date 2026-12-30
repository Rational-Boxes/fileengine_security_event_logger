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

"""End-to-end consumer tests against real Redis + Postgres (skipped if either is
unreachable). Each test uses a unique throwaway stream/group so it never touches
the production audit stream."""
from __future__ import annotations

import json
import os
import uuid

import pytest

from audit_service.consumer import AuditConsumer, RedisAuditSource
from audit_service.naming import schema_for_tenant

pytestmark = pytest.mark.live


class _NoCoreRecords:
    """A puller that finds nothing to drain.

    These tests are about the QUEUE path, so they inject a puller that has
    already drained rather than standing up a core. The precedence rule itself —
    that the core is consulted and drained before any queue event is recorded —
    is covered in test_accountability.py and the E2E script, including the case
    where the core is unreachable and the sink must refuse.
    """

    def drain(self, conn, tenant, heads, asserted_seq=None):
        return 0

    def drain_all(self, conn, heads):
        return 0


@pytest.fixture()
def test_stream(config, redis_client):
    """Point the config at a private stream/group and clean it up after."""
    name = f"test:audit:{os.getpid()}:{uuid.uuid4().hex[:8]}"
    config.audit_stream = name
    config.audit_group = "audit-writer-test"
    config.dead_letter_stream = name + ":dead"
    config.read_block_ms = 200
    yield config
    try:
        redis_client.delete(name, name + ":dead")
    except Exception:
        pass


def _publish(redis_client, stream, env):
    redis_client.xadd(stream, {"payload": json.dumps(env)})


def _env(tenant, **extra):
    return {"event_id": str(uuid.uuid4()), "ts": "2026-07-10T09:00:00Z", "tenant": tenant,
            "category": "auth", "action": "login_failure", "outcome": "denied",
            "actor": "mallory", **extra}


def test_end_to_end_drain_writes_and_acks(test_stream, redis_client, pg_conn, audit_schema):
    schema = schema_for_tenant(audit_schema)
    stream = test_stream.audit_stream
    _publish(redis_client, stream, _env(audit_schema, source_addr="10.0.0.9"))
    _publish(redis_client, stream, _env(audit_schema, source_addr="10.0.0.9"))

    consumer = AuditConsumer(test_stream, connect_fn=lambda: pg_conn,
                             puller=_NoCoreRecords())
    source = RedisAuditSource(test_stream)
    source.ensure_group()
    acked = consumer.process(source)

    assert acked == 2
    assert consumer.written == 2
    with pg_conn.cursor() as cur:
        cur.execute(f'SELECT count(*) FROM "{schema}".audit_log WHERE action = %s',
                    ("login_failure",))
        assert cur.fetchone()[0] == 2

    # Everything acked → nothing pending for the group.
    pending = redis_client.xpending(stream, test_stream.audit_group)
    assert pending["pending"] == 0


def test_poison_message_is_dropped_not_blocking(test_stream, redis_client, pg_conn, audit_schema):
    schema = schema_for_tenant(audit_schema)
    stream = test_stream.audit_stream
    _publish(redis_client, stream, {"garbage": True})          # poison
    _publish(redis_client, stream, _env(audit_schema))          # good

    consumer = AuditConsumer(test_stream, connect_fn=lambda: pg_conn,
                             puller=_NoCoreRecords())
    source = RedisAuditSource(test_stream)
    source.ensure_group()
    acked = consumer.process(source)

    assert acked == 2
    assert consumer.dropped == 1 and consumer.written == 1
    with pg_conn.cursor() as cur:
        cur.execute(f'SELECT count(*) FROM "{schema}".audit_log')
        assert cur.fetchone()[0] == 1
    assert redis_client.xpending(stream, test_stream.audit_group)["pending"] == 0


def test_redelivery_via_reprocess_is_idempotent(test_stream, redis_client, pg_conn, audit_schema):
    """Simulate crash-before-ack: read without acking, then reprocess the pending
    entry — the row must not double-insert.

    NOTE (2026-12-30 review): this measures the WRITER's idempotency only; the
    re-read of the pending list ('0') is done by the test itself. The product's
    own replay (BUG-A6, fixed) is covered by
    test_the_consumer_replays_its_pending_list_after_a_failed_write below."""
    schema = schema_for_tenant(audit_schema)
    stream = test_stream.audit_stream
    env = _env(audit_schema)
    _publish(redis_client, stream, env)

    source = RedisAuditSource(test_stream)
    source.ensure_group()

    # First delivery: write + commit, but do NOT ack (simulate crash).
    from audit_service.writer import write_batch
    from audit_service.envelope import parse_envelope
    entries = source.read(count=10, block_ms=200)
    write_batch(pg_conn, [parse_envelope(e) for _id, e in entries], {})
    pg_conn.commit()

    # Redelivery: the same entry is still pending; reprocessing must no-op.
    reclaimed = source._client().xreadgroup(
        source.group, source.consumer, {stream: "0"}, count=10)
    consumer = AuditConsumer(test_stream, connect_fn=lambda: pg_conn,
                             puller=_NoCoreRecords())
    # feed the pending entry back through the writer path
    from audit_service.envelope import parse_envelope as pe
    pending_rows = []
    for _s, msgs in reclaimed:
        for _mid, fields in msgs:
            pending_rows.append(pe(json.loads(fields[b"payload"])))
    write_batch(pg_conn, pending_rows, {})
    pg_conn.commit()

    with pg_conn.cursor() as cur:
        cur.execute(f'SELECT count(*) FROM "{schema}".audit_log')
        assert cur.fetchone()[0] == 1


def test_the_consumer_replays_its_pending_list_after_a_failed_write(
        test_stream, redis_client, config, audit_schema):
    """BUG-A6 (fixed), on real Redis + Postgres: a transient database failure
    leaves the batch pending, and the NEXT cycle writes and acks it."""
    from audit_service import db
    schema = schema_for_tenant(audit_schema)
    stream = test_stream.audit_stream
    env = _env(audit_schema)
    _publish(redis_client, stream, env)
    calls = []

    def connect():
        calls.append(1)
        if len(calls) == 1:
            raise OSError("transient: connection refused")
        return db.connect(config)

    consumer = AuditConsumer(test_stream, connect_fn=connect, puller=_NoCoreRecords())
    source = RedisAuditSource(test_stream)
    source.ensure_group()
    assert consumer.process(source) == 0
    assert redis_client.xpending(stream, test_stream.audit_group)["pending"] == 1
    assert consumer.process(source) == 1
    assert redis_client.xpending(stream, test_stream.audit_group)["pending"] == 0
    conn = db.connect(config)
    try:
        with conn.cursor() as cur:
            cur.execute(f'SELECT count(*) FROM "{schema}".audit_log WHERE event_id = %s',
                        (env["event_id"],))
            assert cur.fetchone()[0] == 1
    finally:
        conn.close()


def test_poison_goes_to_the_dead_letter_stream_and_claims_work(
        test_stream, redis_client, pg_conn, audit_schema):
    """Real XADD/XACK/XAUTOCLAIM shapes: poison is diverted with its raw bytes,
    and an entry another consumer left pending is claimed and written."""
    stream = test_stream.audit_stream
    redis_client.xadd(stream, {"payload": b"\xff\xfe not utf-8"})
    _publish(redis_client, stream, _env(audit_schema))
    source = RedisAuditSource(test_stream)
    source.ensure_group()
    # Another consumer reads the good one and dies without acking.
    other = RedisAuditSource(test_stream, consumer_name="writer-dead")
    got = other.read(count=10, block_ms=200)
    assert len(got) == 2

    test_stream.claim_min_idle_ms = 1
    consumer = AuditConsumer(test_stream, connect_fn=lambda: pg_conn,
                             puller=_NoCoreRecords())
    import time as _t
    _t.sleep(0.01)
    assert consumer.process(source) == 2      # startup PEL empty -> claim both
    assert redis_client.xpending(stream, test_stream.audit_group)["pending"] == 0
    dead = redis_client.xrange(test_stream.dead_letter_stream)
    assert len(dead) == 1
    assert dead[0][1][b"payload"] == b"\xff\xfe not utf-8"
    assert consumer.written == 1 and consumer.dropped == 1


def test_sanitised_text_and_detail_are_storable(test_stream, redis_client, pg_conn,
                                               audit_schema):
    """BUG-A4 (fixed), on real Postgres: NUL and lone surrogates in text and in
    detail used to fail the INSERT for the whole batch."""
    schema = schema_for_tenant(audit_schema)
    stream = test_stream.audit_stream
    env = _env(audit_schema, actor="ma\x00llory", source_iface="g\udc80rpc",
               detail={"k\x00": ["v\x00", "\ud800"], "big": 1e20})
    redis_client.xadd(stream, {"payload": json.dumps(env).encode("utf-8", "surrogatepass")})
    consumer = AuditConsumer(test_stream, connect_fn=lambda: pg_conn,
                             puller=_NoCoreRecords())
    source = RedisAuditSource(test_stream)
    source.ensure_group()
    consumer.process(source)
    with pg_conn.cursor() as cur:
        cur.execute(f'SELECT actor, source_iface FROM "{schema}".audit_log WHERE event_id = %s',
                    (env["event_id"],))
        row = cur.fetchone()
    assert row is not None, "the sanitised event must be recorded"
    assert "\x00" not in row[0] and row[0].startswith("ma")
    # A large float in detail (stored by JSONB as an integer) must verify: the
    # hash input text has to be what JSONB prints back.
    from audit_service.verify import verify_chain
    res = verify_chain(pg_conn, audit_schema)
    assert res.ok, res
