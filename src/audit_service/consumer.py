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

"""The audit consumer: drain the aggregating sink → write → commit → ack.

A background worker (separate process, like CSAI's ingest and the discussion
consumer) that reads the ``fileengine:audit`` Redis Stream through a consumer
group and, for each batch:

  1. parses envelopes into rows. A message that can never be written (poison)
     is diverted to the dead-letter stream and acked there — one bad message
     must neither block the stream forever nor take its batch with it;
  2. writes the valid rows in one transaction and commits;
  3. acks the valid messages *only after* the commit succeeds.

At-least-once delivery + the ``(event_id, ts)`` idempotency key mean a crash
between commit and ack simply re-delivers and the re-insert no-ops.

RETRY (BUG-A6). ``XREADGROUP ... >`` only ever returns entries never delivered
to the group, so an un-acked message is invisible to it: before this, a failed
write left its batch in the pending list (PEL) for good and the security events
were silently lost. Now the consumer re-reads its own PEL (id ``0``) at start
and after every failed cycle, and periodically XAUTOCLAIMs entries any consumer
of the group left idle (the folder_actions retry pattern). Re-read entries are
written ONE PER TRANSACTION, so a single bad row cannot fail its neighbours. A
row whose own write fails while the database is otherwise healthy (a fresh
connection answers ``SELECT 1``) counts an attempt; after
``AUDIT_MAX_WRITE_ATTEMPTS`` it is diverted to ``AUDIT_DEAD_LETTER_STREAM`` with
its raw payload, loudly. A failure the database or the core is to blame for
(connection lost, accountability drain failed) counts nothing: an outage must
never push good events into the dead-letter stream.

The dead-letter stream is never trimmed by this service. An entry there is a
security event that was NOT recorded in the chain; it needs a human.

``process`` is a single pure-ish cycle (unit/live-tested); ``run_forever`` is the
loop with reconnect/backoff. Launch: ``audit-consumer``.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import Callable, List, Tuple

from . import db
from .accountability import GLOBAL_CHAIN_KEY, IntegrityBreak, StaleRead
from .core_client import CoreAccountabilityClient
from .cursors import CursorStore
from .envelope import InvalidEnvelope, parse_envelope
from .puller import AccountabilityPuller
from .writer import write_batch

log = logging.getLogger("audit_service.consumer")

Entry = Tuple[str, dict]

# A dead-letter reason is a diagnostic, not a record: keep it bounded.
_REASON_MAX = 500


def _decode(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)


class RedisAuditSource:
    """XREADGROUP over the aggregating audit stream for the writer's group."""

    def __init__(self, config, consumer_name: str | None = None):
        self.config = config
        self.stream = config.audit_stream
        self.group = config.audit_group
        self.consumer = consumer_name or config.consumer_name
        self.dead_letter_stream = getattr(config, "dead_letter_stream", None) \
            or self.stream + ":dead"
        self._redis = None
        # Raw fields of the entries handed out by the LAST read, so a message
        # diverted to the dead-letter stream carries its exact original bytes.
        # Replaced on every read: bounded by the read count.
        self._raw: dict = {}

    def _client(self):
        if self._redis is None:
            import redis
            self._redis = redis.Redis(
                host=self.config.redis_host, port=self.config.redis_port,
                password=self.config.redis_password or None, db=self.config.redis_db)
        return self._redis

    def ensure_group(self) -> None:
        import redis
        try:
            self._client().xgroup_create(self.stream, self.group, id="0", mkstream=True)
        except redis.ResponseError as e:
            if "BUSYGROUP" not in str(e):
                raise

    @staticmethod
    def _parse(fields) -> dict:
        """The decoded ``payload``; ``{}`` (poison) when it cannot be decoded.

        Strict UTF-8 on purpose: a payload that is not UTF-8 is not an envelope
        (and is kept verbatim in the dead-letter stream), but its
        UnicodeDecodeError used to escape ``read()`` and strand the whole read
        batch in the PEL (BUG-A7)."""
        if not fields:
            return {}
        raw = fields.get(b"payload") or fields.get("payload")
        try:
            if isinstance(raw, (bytes, bytearray)):
                raw = raw.decode("utf-8")
            return json.loads(raw) if raw else {}
        except (ValueError, TypeError, RecursionError):
            return {}

    def _collect(self, messages) -> List[Entry]:
        self._raw = {}
        out: List[Entry] = []
        for msg_id, fields in messages or []:
            mid = _decode(msg_id)
            self._raw[mid] = fields
            out.append((mid, self._parse(fields)))
        return out

    def read(self, count: int = 256, block_ms: int = 5000) -> List[Entry]:
        resp = self._client().xreadgroup(self.group, self.consumer, {self.stream: ">"},
                                         count=count, block=block_ms)
        return self._collect([m for _stream, msgs in resp or [] for m in msgs])

    def read_pending(self, count: int = 256) -> List[Entry]:
        """This consumer's delivered-but-un-acked entries (its PEL), oldest first."""
        resp = self._client().xreadgroup(self.group, self.consumer, {self.stream: "0"},
                                         count=count)
        return self._collect([m for _stream, msgs in resp or [] for m in msgs])

    def claim_stale(self, min_idle_ms: int, count: int = 256) -> List[Entry]:
        """Entries any consumer of the group has left un-acked for at least
        ``min_idle_ms``, now claimed by (and pending on) this consumer."""
        resp = self._client().xautoclaim(self.stream, self.group, self.consumer,
                                         min_idle_time=int(min_idle_ms), start_id="0-0",
                                         count=count)
        if resp and len(resp) > 2 and resp[2]:
            # Redis 7 drops entries trimmed from the stream out of the PEL itself
            # and names them here. Nothing can be recovered; say so loudly.
            log.critical("AUDIT EVENTS LOST: %d pending entr(ies) were trimmed from %s "
                         "before they were written: %s", len(resp[2]), self.stream,
                         [_decode(i) for i in resp[2]][:20])
        return self._collect(resp[1] if resp and len(resp) > 1 else [])

    def is_trimmed(self, msg_id: str) -> bool:
        """A pending entry whose body is gone from the stream (fields nil)."""
        return msg_id in self._raw and not self._raw[msg_id]

    def dead_letter(self, msg_id: str, reason: str, attempts: int) -> None:
        """Copy the entry, raw, to the dead-letter stream, THEN ack it.

        Not atomic: a crash between the two re-delivers the entry and it is
        diverted twice (same ``source_id``), which is the safe direction."""
        fields = self._raw.get(msg_id) or {}
        payload = fields.get(b"payload") or fields.get("payload") or b""
        self._client().xadd(self.dead_letter_stream, {
            "payload": payload,
            "source_stream": self.stream,
            "source_id": msg_id,
            "group": self.group,
            "consumer": self.consumer,
            "attempts": str(int(attempts)),
            "reason": reason[:_REASON_MAX],
            "diverted_at": datetime.now(timezone.utc).isoformat(),
        })
        self.ack([msg_id])
        self._raw.pop(msg_id, None)

    def ack(self, msg_ids: List[str]) -> None:
        if msg_ids:
            self._client().xack(self.stream, self.group, *msg_ids)


class AuditConsumer:
    def __init__(self, config, connect_fn: Callable | None = None, puller=None):
        self.config = config
        self._connect = connect_fn or (lambda: db.connect(config))
        self._conn = None
        self._heads: dict = {}  # per-chain head row_hash cache (§7); reseeds from DB
        self.written = 0   # rows handed to write_batch (pre-dedup)
        self.dropped = 0   # messages diverted to the dead-letter stream (never written)
        self._schema_ready = False
        # Pending-entry retry state (BUG-A6). Start by re-reading our own PEL:
        # whatever was in flight when this consumer last stopped is invisible
        # to '>' reads.
        self._replay = True
        self._next_claim = 0.0
        self._attempts: dict = {}   # msg id -> failed isolated writes (DB healthy)
        self._failed = False        # last cycle failed: run_forever backs off
        # The core's accountability pull. Injectable so tests can drive it
        # without a live core; None disables precedence entirely, which is only
        # ever right in a unit test.
        self._cursors = CursorStore()
        self._puller = puller if puller is not None else AccountabilityPuller(
            config, CoreAccountabilityClient(config), self._cursors)
    def _conn_get(self):
        if self._conn is None or getattr(self._conn, "closed", False):
            self._conn = self._connect()
            self._schema_ready = False
        if not self._schema_ready:
            # The cursor table is ours, created on demand like the daily audit
            # partitions. Committed immediately so a later rollback of a batch
            # cannot take the table with it.
            self._cursors.ensure_schema(self._conn)
            self._conn.commit()
            self._schema_ready = True
        return self._conn

    def _reset_conn(self) -> None:
        try:
            if self._conn is not None:
                self._conn.close()
        except Exception:
            pass
        self._conn = None
        # A rolled-back batch may have advanced heads for rows that never
        # committed; drop the cache so it reseeds from the committed DB state.
        self._heads = {}

    def _drain_core_first(self, conn, rows) -> None:
        """Precedence (§4.3.3): the core table is the FIRST authority.

        On any incoming queue event, from any subsystem, the core's
        accountability records are consulted and drained BEFORE that event is
        recorded — never the reverse, and never partially.

        The reason is this log's own chain. It is tamper-evident across all
        sources, and a chain records the order in which it was written.
        Appending a subsystem event while authoritative core records that
        happened EARLIER are still unread would place them out of temporal order
        permanently, and a tamper-evident structure cannot be re-sorted after the
        fact — that is precisely what it exists to prevent. So the core becomes
        the anchor everything else is sequenced against.

        Scoped per tenant (§4.3.5): an event for tenant X drains X's chain, not
        everyone's. A backlog in one tenant never delays recording for another,
        and the work per event is bounded by that tenant's own backlog.
        """
        if self._puller is None:
            return
        tenants = {r.tenant for r in rows if r.scope == "tenant" and r.tenant}
        # The global chain first: it carries tenant deletions, and acting on one
        # before draining a tenant we are about to forget avoids re-creating that
        # tenant's cursor moments after dropping it.
        for tenant in [None] + sorted(tenants):
            try:
                self._puller.drain(conn, tenant, self._heads)
            except (IntegrityBreak, StaleRead):
                # Deliberately re-raised: recording a subsystem event while the
                # core's own records for that tenant are unread or unverifiable
                # would break the ordering guarantee this whole rule buys. A core
                # outage already stops the platform, so blocking here costs
                # nothing that was not already lost.
                raise
            except Exception:
                log.exception("accountability drain failed for tenant %r before "
                              "recording queue events", tenant)
                raise

    def _db_healthy(self) -> bool:
        """Does a FRESH connection answer? Decides whether a failed single-row
        write is that row's fault (counts an attempt) or the database's."""
        try:
            conn = self._conn_get()
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
            conn.rollback()
            return True
        except Exception:  # noqa: BLE001 — any failure means "not attributable"
            self._reset_conn()
            return False

    def _divert(self, source: RedisAuditSource, msg_id: str, reason: str,
                attempts: int) -> int:
        """Dead-letter one message. Returns 1 when it was acked, else 0."""
        log.critical("AUDIT EVENT NOT RECORDED: message %s diverted to %s after %d "
                     "attempt(s): %s", msg_id, source.dead_letter_stream, attempts,
                     reason[:_REASON_MAX])
        try:
            source.dead_letter(msg_id, reason, attempts)
        except Exception:
            log.exception("could not dead-letter audit message %s; it stays pending",
                          msg_id)
            self._replay = self._failed = True
            return 0
        self._attempts.pop(msg_id, None)
        self.dropped += 1
        return 1

    def _parse_all(self, source, entries) -> Tuple[list, int]:
        """``([(msg_id, row)], n_diverted)``. ANY exception parsing one entry
        makes it poison — never the batch's problem (BUG-A1/A2)."""
        rows, diverted = [], 0
        for msg_id, env in entries:
            if source.is_trimmed(msg_id):
                diverted += self._divert(source, msg_id, "entry was trimmed from the "
                                         "stream before it was written; payload lost", 1)
                continue
            try:
                rows.append((msg_id, parse_envelope(env)))
            except Exception as e:  # noqa: BLE001 — InvalidEnvelope or a parser bug
                diverted += self._divert(source, msg_id, f"invalid envelope: {e}", 1)
        return rows, diverted

    def _process_isolated(self, source: RedisAuditSource, entries: List[Entry]) -> int:
        """Retry path: one transaction per row, attempts counted per row."""
        rows, acked = self._parse_all(source, entries)
        limit = max(1, int(getattr(self.config, "max_write_attempts", 5)))
        for msg_id, row in rows:
            try:
                conn = self._conn_get()
                self._drain_core_first(conn, [row])
            except Exception:
                # The database or the core: not this row's fault, count nothing.
                log.exception("audit retry: drain/connect failed; %s stays pending", msg_id)
                self._reset_conn()
                self._replay = self._failed = True
                break
            try:
                write_batch(conn, [row], self._heads)
                conn.commit()
            except Exception as e:
                self._reset_conn()
                if not self._db_healthy():
                    log.exception("audit retry: database unavailable; %s stays pending",
                                  msg_id)
                    self._replay = self._failed = True
                    break
                n = self._attempts[msg_id] = self._attempts.get(msg_id, 0) + 1
                log.exception("audit write of message %s failed (attempt %d/%d)",
                              msg_id, n, limit)
                if n >= limit:
                    acked += self._divert(source, msg_id,
                                          f"write failed {n} times: {e!r}", n)
                else:
                    self._replay = self._failed = True
                continue
            source.ack([msg_id])
            self._attempts.pop(msg_id, None)
            self.written += 1
            acked += 1
        return acked

    def process(self, source: RedisAuditSource) -> int:
        """Run one read→drain→write→ack cycle. Returns the number of messages acked."""
        self._failed = False
        if self._replay:
            pending = source.read_pending(self.config.read_count)
            if pending:
                return self._process_isolated(source, pending)
            self._replay = False
        now = time.monotonic()
        if now >= self._next_claim:
            self._next_claim = now + max(1, int(getattr(self.config, "claim_interval_s", 60)))
            try:
                claimed = source.claim_stale(
                    getattr(self.config, "claim_min_idle_ms", 300000), self.config.read_count)
            except Exception:
                log.exception("audit consumer could not claim idle pending entries")
                claimed = []
            if claimed:
                log.warning("audit consumer claimed %d idle pending entr(ies)", len(claimed))
                return self._process_isolated(source, claimed)

        entries = source.read(self.config.read_count, self.config.read_block_ms)
        if not entries:
            return 0

        parsed, acked = self._parse_all(source, entries)
        if parsed:
            rows = [r for _mid, r in parsed]
            valid_ids = [mid for mid, _r in parsed]
            try:
                conn = self._conn_get()
                # Drain and append every pending authoritative core record FIRST,
                # in the same transaction, so the interleave is atomic.
                self._drain_core_first(conn, rows)
                write_batch(conn, rows, self._heads)
                conn.commit()
            except Exception:
                log.exception("audit write failed; not acking %d msg(s) — retrying them "
                              "one by one from the pending list", len(valid_ids))
                self._reset_conn()  # rollback happens on close; force a fresh conn
                self._replay = self._failed = True
                return acked
            source.ack(valid_ids)
            self.written += len(rows)
            acked += len(valid_ids)

        return acked

    def run_forever(self, source: RedisAuditSource, backoff_s: float = 2.0) -> None:
        source.ensure_group()
        log.info("audit consumer — stream=%s group=%s consumer=%s dead-letter=%s",
                 self.config.audit_stream, self.config.audit_group,
                 self.config.consumer_name, source.dead_letter_stream)
        while True:
            try:
                self.process(source)
            except Exception:
                log.exception("audit consumer cycle failed; backing off %.1fs", backoff_s)
                self._reset_conn()
                self._replay = True
                time.sleep(backoff_s)
                continue
            if self._failed:
                # A pending-list replay does not block; without this a database
                # outage would spin.
                time.sleep(backoff_s)


def main() -> None:
    from .config import Config, load_dotenv

    logging.basicConfig(level=logging.INFO)
    load_dotenv()
    config = Config()
    AuditConsumer(config).run_forever(RedisAuditSource(config))


if __name__ == "__main__":
    main()
