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

"""``CursorStore.ensure_schema`` must not lock an up-to-date cursor table.

Found live on the dev stack: the consumer re-runs ensure_schema on every
reconnect, ``ADD COLUMN IF NOT EXISTS`` takes ACCESS EXCLUSIVE even when the
column exists, and the poller holds the table for a whole drain pass. The ALTER
queued, hit the statement timeout, the consumer reconnected and queued again,
and 157k audit entries sat pending.
"""
from __future__ import annotations

import pytest

from audit_service.cursors import DDL, MIGRATIONS, CursorStore

ALL_COLUMNS = {"tenant", "recorded_until", "last_seq", "last_hash", "updated_at",
               "last_polled_at", "halted_at", "halted_seq", "halted_reason"}


class _Cur:
    def __init__(self, table_exists: bool, columns: set):
        self.table_exists = table_exists
        self.columns = set(columns)
        self.executed: list[str] = []
        self._last = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append(sql)
        self._last = sql
        if sql == DDL:
            self.table_exists = True
            self.columns |= ALL_COLUMNS

    def fetchone(self):
        assert "to_regclass" in self._last
        return (self.table_exists,)

    def fetchall(self):
        assert "information_schema.columns" in self._last
        return [(c,) for c in sorted(self.columns)]


class _Conn:
    def __init__(self, cur):
        self._cur = cur

    def cursor(self):
        return self._cur


def _ddl_run(cur) -> list[str]:
    return [s for s in cur.executed
            if s == DDL or s.lstrip().upper().startswith("ALTER")]


def test_up_to_date_table_runs_no_ddl():
    cur = _Cur(True, ALL_COLUMNS)
    CursorStore().ensure_schema(_Conn(cur))
    assert _ddl_run(cur) == []


def test_missing_table_is_created():
    cur = _Cur(False, set())
    CursorStore().ensure_schema(_Conn(cur))
    assert DDL in cur.executed


@pytest.mark.parametrize("column,statement", MIGRATIONS)
def test_only_the_missing_column_is_added(column, statement):
    cur = _Cur(True, ALL_COLUMNS - {column})
    CursorStore().ensure_schema(_Conn(cur))
    assert _ddl_run(cur) == [statement]


def test_ensure_schema_does_not_wait_on_a_held_table(config, pg_conn):
    """Live: another transaction holding the table must not block a re-run."""
    from audit_service import db

    store = CursorStore()
    store.ensure_schema(pg_conn)
    pg_conn.commit()

    holder = db.connect(config)
    try:
        with holder.cursor() as cur:
            # What the poller holds mid-pass: rows read and written.
            cur.execute("LOCK TABLE accountability_cursor IN ROW EXCLUSIVE MODE")
        with pg_conn.cursor() as cur:
            cur.execute("SET LOCAL lock_timeout = '2s'")
        # Before the fix this raised LockNotAvailable after 2 s.
        store.ensure_schema(pg_conn)
        pg_conn.commit()
    finally:
        holder.rollback()
        holder.close()
