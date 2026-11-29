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

"""The query builder's WHERE clause and the replay SQL, without a database."""
from __future__ import annotations

from audit_service import queries


def test_actions_list_is_any_of():
    where, params = queries._build_where({"actions": ["login_failure", "login_success"]})
    assert where == " WHERE action = ANY(%s)"
    assert params == [["login_failure", "login_success"]]


def test_empty_actions_list_is_no_filter():
    assert queries._build_where({"actions": []}) == ("", [])
    assert queries._build_where({"actions": [None, ""]}) == ("", [])


def test_exclude_actions():
    where, params = queries._build_where({"exclude_actions": ["audit_read"]})
    assert where == " WHERE action <> ALL(%s)"
    assert params == [["audit_read"]]


class _Cur:
    def __init__(self, sink):
        self.sink = sink

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params):
        self.sink.append((sql, params))

    def fetchall(self):
        return []


class _Conn:
    def __init__(self):
        self.sql = []

    def cursor(self):
        return _Cur(self.sql)


def test_replay_takes_the_newest_rows_then_orders_them_oldest_first():
    conn = _Conn()
    queries.query_ascending(conn, "acme", {"category": "auth"}, limit=7)
    sql, params = conn.sql[0]
    # newest N in the inner query, chronological in the outer
    assert "ORDER BY seq DESC LIMIT %s" in sql
    assert sql.rstrip().endswith("ORDER BY seq")
    assert params[-1] == 7
