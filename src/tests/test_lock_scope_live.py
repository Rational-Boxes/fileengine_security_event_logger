# Copyright (C) 2027 James Hickman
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

"""How long the audit service holds its locks — reproduced live 2027-01-02.

After a core restart every accountability read took ~2 s (the core rebuilt its
tenant contexts), and the poller drained all 298 dev tenants in ONE transaction.
For the ~10 minutes of that pass it held the global cursor row, the chain
append locks and, having created a new day's partition, ACCESS EXCLUSIVE on
``audit_log_global``. The consumer drains the global chain before every batch,
blocked on that row, hit its statement timeout and retried: no audit event was
recorded until the pass ended.

What must hold instead:
  * the poller commits each chain as it finishes it, so nothing it did for one
    tenant is still locked while it waits on the core for the next;
  * a failed chain is rolled back alone, and the pass goes on;
  * the poll heartbeat never waits for a cursor row another drainer holds;
  * writing into a partition that already exists takes no lock on the parent;
  * a rules read does not leave its transaction open.
"""
from __future__ import annotations

import os
import threading

import psycopg
import pytest

from audit_service import db
from audit_service.accountability import GLOBAL_CHAIN_KEY
from audit_service.cursors import CursorStore
from audit_service.naming import schema_for_tenant
from audit_service.poller import AccountabilityPoller
from audit_service.puller import AccountabilityPuller, _to_audit_row
from audit_service.writer import write_batch

from .conftest import AUDIT_LOG_DDL
from .test_puller import FakeCore, build_chain

pytestmark = pytest.mark.live


@pytest.fixture()
def cursor_store(pg_conn):
    store = CursorStore()
    store.ensure_schema(pg_conn)
    pg_conn.commit()
    yield store
    with pg_conn.cursor() as cur:
        # NOT the global cursor: it is the dev stack's real one, and deleting it
        # makes the running poller replay the whole global chain.
        cur.execute("DELETE FROM accountability_cursor WHERE tenant LIKE %s", ("audit_it_%",))
    pg_conn.commit()


@pytest.fixture()
def tenants(pg_conn):
    """Three throwaway tenant schemas, each with a real partitioned audit_log."""
    names = [f"audit_it_ls{i}_{os.getpid()}" for i in range(3)]
    with pg_conn.cursor() as cur:
        for t in names:
            s = schema_for_tenant(t)
            cur.execute(f'DROP SCHEMA IF EXISTS "{s}" CASCADE')
            cur.execute(f'CREATE SCHEMA "{s}"')
            cur.execute(AUDIT_LOG_DDL.format(schema=s))
    pg_conn.commit()
    yield names
    with pg_conn.cursor() as cur:
        for t in names:
            cur.execute(f'DROP SCHEMA IF EXISTS "{schema_for_tenant(t)}" CASCADE')
            cur.execute("DELETE FROM accountability_cursor WHERE tenant = %s", (t,))
    pg_conn.commit()


def _count(conn, tenant) -> int:
    with conn.cursor() as cur:
        cur.execute(f'SELECT count(*) FROM "{schema_for_tenant(tenant)}".audit_log')
        n = cur.fetchone()[0]
    conn.commit()
    return n


class GatedCore(FakeCore):
    """A FakeCore whose read for one tenant waits until released — the slow core."""

    def __init__(self, chains, gate_tenant):
        super().__init__(chains)
        self.gate_tenant = gate_tenant
        self.waiting = threading.Event()
        self.release = threading.Event()

    def fetch(self, tenant, newer_than_ts_micros, limit):
        if tenant == self.gate_tenant and not self.release.is_set():
            self.waiting.set()
            assert self.release.wait(30), "the test never released the gate"
        return super().fetch(tenant, newer_than_ts_micros, limit)


class FailingFor(FakeCore):
    def __init__(self, chains, bad):
        super().__init__(chains)
        self.bad = bad

    def fetch(self, tenant, newer_than_ts_micros, limit):
        if tenant == self.bad:
            raise RuntimeError("core unavailable for this tenant")
        return super().fetch(tenant, newer_than_ts_micros, limit)


def _poller(config, core, cursors, tenant_list):
    puller = AccountabilityPuller(config, core, cursors)
    puller.list_tenants = lambda conn: list(tenant_list)   # not every tenant on the dev DB
    return AccountabilityPoller(config, puller=puller)


# ── the poller commits per chain ─────────────────────────────────────────────

def test_a_pass_holds_nothing_for_a_finished_chain_while_it_waits_on_the_next(
        config, pg_conn, cursor_store, tenants):
    a, b, _c = tenants
    core = GatedCore({a: build_chain(3, tenant_key=""), b: build_chain(2)}, gate_tenant=b)
    poller = _poller(config, core, cursor_store, [a, b])
    poller.cursors = cursor_store

    t = threading.Thread(target=poller.pass_once, daemon=True)
    t.start()
    try:
        assert core.waiting.wait(20), "the pass never reached the gated tenant"

        other = db.connect(config)
        try:
            # Tenant A's records are already committed, not parked in the pass.
            assert _count(other, a) == 3
            with other.cursor() as cur:
                cur.execute("SET LOCAL lock_timeout = '1s'")
                # The rows the consumer upserts: the global chain's and A's.
                for key in (GLOBAL_CHAIN_KEY, a):
                    cur.execute("UPDATE accountability_cursor SET last_polled_at = now() "
                                "WHERE tenant = %s", (key,))
                # A's append lock is free: a consumer could record A's events now.
                cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s))",
                            ("audit_chain:" + a,))
                assert cur.fetchone()[0] is True
            other.commit()
        finally:
            other.close()
    finally:
        core.release.set()
        t.join(30)
    assert _count(pg_conn, b) == 2, "the gated tenant is drained once released"


class GatedPage(FakeCore):
    """Pages of `page_size`; the read of page 2 for one tenant waits until released."""

    def __init__(self, chains, gate_tenant, page_size):
        super().__init__(chains, page_size=page_size)
        self.gate_tenant = gate_tenant
        self.reads = 0
        self.waiting = threading.Event()
        self.release = threading.Event()

    def fetch(self, tenant, newer_than_ts_micros, limit):
        if tenant == self.gate_tenant:
            self.reads += 1
            if self.reads == 2 and not self.release.is_set():
                self.waiting.set()
                assert self.release.wait(30), "the test never released the gate"
        return super().fetch(tenant, newer_than_ts_micros, limit)


def test_a_backlog_is_committed_page_by_page(config, pg_conn, cursor_store, tenants):
    """One chain with a backlog: each page commits with its cursor, so a slow
    read of the next page holds nothing. (Dev, 2027-01-02: a replay of ~9,000
    global records at ~2 s per read held the global chain for over a minute.)"""
    a, _b, _c = tenants
    core = GatedPage({a: build_chain(7)}, gate_tenant=a, page_size=3)
    poller = _poller(config, core, cursor_store, [a])
    poller.cursors = cursor_store
    t = threading.Thread(target=poller.pass_once, daemon=True)
    t.start()
    try:
        assert core.waiting.wait(20), "the pass never asked for page 2"
        other = db.connect(config)
        try:
            assert _count(other, a) == 3, "page 1 is committed before page 2 is read"
            with other.cursor() as cur:
                cur.execute("SELECT last_seq FROM accountability_cursor WHERE tenant = %s", (a,))
                assert cur.fetchone()[0] == 3, "and its cursor with it"
                cur.execute("SET LOCAL lock_timeout = '1s'")
                cur.execute("UPDATE accountability_cursor SET last_polled_at = now() "
                            "WHERE tenant = %s", (a,))
                cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s))", ("audit_chain:" + a,))
                assert cur.fetchone()[0] is True
            other.commit()
        finally:
            other.close()
    finally:
        core.release.set()
        t.join(30)
    assert _count(pg_conn, a) == 7


def test_a_failed_chain_is_rolled_back_alone_and_the_pass_goes_on(
        config, pg_conn, cursor_store, tenants):
    a, b, c = tenants
    core = FailingFor({a: build_chain(2), b: build_chain(2), c: build_chain(4)}, bad=b)
    poller = _poller(config, core, cursor_store, [a, b, c])
    poller.cursors = cursor_store
    poller.pass_once()

    assert _count(pg_conn, a) == 2
    assert _count(pg_conn, b) == 0
    assert _count(pg_conn, c) == 4, "the tenant after the failure was still drained"
    assert poller._conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE, \
        "the pass left a transaction open"
    # The failed chain's heartbeat was not touched: an erroring chain stays stale.
    with pg_conn.cursor() as cur:
        cur.execute("SELECT last_polled_at FROM accountability_cursor WHERE tenant = %s", (b,))
        row = cur.fetchone()
    pg_conn.commit()
    assert row is None or row[0] is None


def test_the_pass_ends_with_no_open_transaction(config, pg_conn, cursor_store, tenants):
    a, _b, _c = tenants
    poller = _poller(config, FakeCore({a: build_chain(1)}), cursor_store, [a])
    poller.cursors = cursor_store
    poller.pass_once()
    assert poller._conn.info.transaction_status == psycopg.pq.TransactionStatus.IDLE


# ── the heartbeat does not wait ──────────────────────────────────────────────

def test_the_heartbeat_skips_a_row_another_drainer_holds(config, pg_conn, cursor_store, tenants):
    a, _b, _c = tenants
    cursor_store.touch_polled(pg_conn, a)
    pg_conn.commit()

    holder = db.connect(config)
    try:
        with holder.cursor() as cur:
            cur.execute("SELECT 1 FROM accountability_cursor WHERE tenant = %s FOR UPDATE", (a,))
        with pg_conn.cursor() as cur:
            cur.execute("SET LOCAL lock_timeout = '1s'")
        # Before the fix: LockNotAvailable after 1 s (in production, the 10 s
        # statement timeout, and the consumer's whole batch failed with it).
        cursor_store.touch_polled(pg_conn, a)
        pg_conn.commit()
    finally:
        holder.rollback()
        holder.close()


def test_the_heartbeat_still_records_the_poll(pg_conn, cursor_store, tenants):
    a, _b, _c = tenants
    with pg_conn.cursor() as cur:
        cur.execute("SELECT now()")
        before = cur.fetchone()[0]
    pg_conn.commit()
    cursor_store.touch_polled(pg_conn, a)      # creates the row
    pg_conn.commit()
    cursor_store.touch_polled(pg_conn, a)      # and updates it
    pg_conn.commit()
    with pg_conn.cursor() as cur:
        cur.execute("SELECT last_polled_at FROM accountability_cursor WHERE tenant = %s", (a,))
        (polled,) = cur.fetchone()
    pg_conn.commit()
    assert polled is not None and polled >= before


# ── partitions ───────────────────────────────────────────────────────────────

def _parent_locks(conn, parent_regclass: str) -> list[str]:
    with conn.cursor() as cur:
        cur.execute("SELECT mode FROM pg_locks WHERE pid = pg_backend_pid() "
                    "AND relation = to_regclass(%s)", (parent_regclass,))
        return [r[0] for r in cur.fetchall()]


def test_writing_into_an_existing_partition_takes_no_lock_on_the_parent(
        pg_conn, tenants):
    a, _b, _c = tenants
    parent = f'"{schema_for_tenant(a)}".audit_log'
    chain = build_chain(2)
    write_batch(pg_conn, [_to_audit_row(chain[0], a)], {})   # creates the day's partition
    pg_conn.commit()

    write_batch(pg_conn, [_to_audit_row(chain[1], a)], {})
    modes = _parent_locks(pg_conn, parent)
    pg_conn.commit()
    assert "AccessExclusiveLock" not in modes, modes
    assert _count(pg_conn, a) == 2


# ── rules reads ──────────────────────────────────────────────────────────────

def test_rules_reads_do_not_leave_a_transaction_open(config, pg_conn):
    from audit_service.security import RulesStore
    store = RulesStore(lambda: db.connect(config))
    try:
        for read in (lambda: store.rules_for(None), lambda: store.rules_for("default"),
                     lambda: store.list_rules("*"), lambda: store.listing(None),
                     lambda: store.has_rule("*", "no-such-rule")):
            read()
            assert store._c().info.transaction_status == psycopg.pq.TransactionStatus.IDLE
    finally:
        store.close()


def test_a_rules_write_still_commits(config, pg_conn):
    from audit_service.security import RulesStore
    store = RulesStore(lambda: db.connect(config))
    tenant = f"audit_it_rules_{os.getpid()}"
    try:
        rule = {"id": "lock-scope-test", "event": {"action": "login_failed"},
                "window_s": 60, "threshold": 5, "action": "alert"}
        store.upsert_rule(tenant, rule)
        assert store.has_rule(tenant, "lock-scope-test")
        assert store._c().info.transaction_status == psycopg.pq.TransactionStatus.IDLE
    finally:
        store.delete_rule(tenant, "lock-scope-test")
        store.close()
