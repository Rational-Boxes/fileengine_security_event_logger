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

"""Drain health without a database: the scoping filter, the verdict, readyz.

``test_drain_health.py`` covers the same module against a live Postgres and is
skipped wherever there is none — which left ``snapshot``'s tenant scoping, the
``is_healthy`` verdict and /readyz's 200/503 decision with no test that runs on
an infra-less machine (the old readyz test accepted either status). These use a
fake cursor that answers the real SQL's column shape and records what was asked.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from audit_service import drain_health

from . import fuzz_util as fz


class _Cur:
    def __init__(self, conn):
        self.conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.conn.executed.append((sql, params))
        if self.conn.fail:
            raise RuntimeError("relation \"accountability_cursor\" does not exist")
        names = params[0] if params else None
        self._rows = [r for r in self.conn.rows if names is None or r[0] in names]

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return (1,)


class _Conn:
    def __init__(self, rows=(), fail=False):
        self.rows, self.fail, self.executed, self.closed = list(rows), fail, [], False

    def cursor(self):
        return _Cur(self)

    def close(self):
        self.closed = True


def _row(tenant, *, age=1.0, halted=None, halted_seq=None, idle=1.0, seq=5):
    # (tenant, last_seq, recorded_until, polled_age, halted_reason, halted_seq,
    #  halted_age, progress_age) — the SELECT's column order.
    return (tenant, seq, 1756296000000000, age, halted, halted_seq,
            (3.0 if halted else None), idle)


def test_a_tenant_filter_is_passed_to_the_query_and_scopes_the_answer():
    conn = _Conn([_row("old_dropped", age=2_000_000.0), _row("mine", age=2.0)])
    s = drain_health.snapshot(conn, ["mine"])
    sql, params = conn.executed[-1]
    assert "WHERE tenant = ANY(%s)" in sql and params == (["mine"],)
    assert [c["tenant"] for c in s["chains"]] == ["mine"]
    assert drain_health.is_healthy(s) == (True, "ok")


def test_no_filter_means_every_chain_and_one_stale_chain_is_unready():
    conn = _Conn([_row("old_dropped", age=2_000_000.0), _row("mine", age=2.0)])
    s = drain_health.snapshot(conn)
    sql, params = conn.executed[-1]
    assert "WHERE" not in sql and params is None
    assert s["oldest_pass_age_s"] == 2_000_000.0
    ok, reason = drain_health.is_healthy(s)
    assert ok is False and "stale" in reason


def test_an_explicit_empty_selection_never_queries():
    conn = _Conn([_row("a")])
    assert drain_health.snapshot(conn, []) == {"chains": [], "halted": [],
                                               "oldest_pass_age_s": None, "error": None}
    assert conn.executed == []


def test_a_halted_chain_is_unready_names_itself_and_is_not_counted_as_stale():
    conn = _Conn([_row("h", age=9_999_999.0, halted="hash mismatch", halted_seq=7),
                  _row("ok", age=1.0)])
    s = drain_health.snapshot(conn)
    assert s["halted"] == [{"tenant": "h", "seq": 7, "reason": "hash mismatch", "age_s": 3.0}]
    assert s["oldest_pass_age_s"] == 1.0        # the frozen halted cursor is excluded
    ok, reason = drain_health.is_healthy(s)
    assert ok is False and reason == "integrity halt on: h"


def test_a_probe_failure_is_unknown_and_never_raises():
    s = drain_health.snapshot(_Conn(fail=True))
    assert s["error"] and s["chains"] == []
    ok, reason = drain_health.is_healthy(s)
    assert ok is True and reason.startswith("drain state unavailable")


@pytest.mark.parametrize("age,expect", [(None, True), (0.0, True), (600.0, True),
                                        (600.0001, False), (1e18, False)])
def test_staleness_boundary(age, expect):
    s = {"chains": [], "halted": [], "oldest_pass_age_s": age, "error": None}
    assert drain_health.is_healthy(s, stale_after_s=600.0)[0] is expect


def test_fuzz_snapshot_scoping_and_verdict():
    """Random cursor tables and filters, including hostile tenant names, NaN /
    negative / huge ages and empty selections. Properties: only selected tenants
    come back; halted chains never feed the age; the verdict follows halts first,
    then the age bound."""
    salt = "drain-snapshot"
    r = fz.rng(salt)
    stale = 600.0
    for i in range(fz.iterations()):
        rows = []
        for j in range(r.randint(0, 6)):
            tenant = r.choice([f"t{j}", fz.text(r, 10) + str(j), "\x00" + str(j), "a" * 300 + str(j)])
            age = r.choice([None, 0.0, -5.0, 1.0, 599.0, 601.0, 1e18])  # inf: BUG-A9
            halted = r.choice([None, None, "break"])
            rows.append(_row(tenant, age=age, halted=halted, halted_seq=r.choice([None, 0, 2 ** 63])))
        names = [t[0] for t in rows]
        pick = None if r.random() < 0.3 else r.sample(names + ["absent"], r.randint(0, len(names)))
        msg = fz.where(salt, i, (rows, pick))
        s = drain_health.snapshot(_Conn(rows), pick)
        expect = [t for t in rows if pick is None or t[0] in pick]
        assert sorted(c["tenant"] for c in s["chains"]) == sorted(t[0] for t in expect), msg
        live_ages = [t[3] for t in expect if t[4] is None and t[3] is not None]
        assert s["oldest_pass_age_s"] == (max(live_ages) if live_ages else None), msg
        ok, _ = drain_health.is_healthy(s, stale)
        want = not any(t[4] for t in expect) and not (live_ages and max(live_ages) > stale)
        assert ok is want, msg


@pytest.mark.xfail(strict=True, reason="BUG-A9: is_healthy formats int(age) and raises "
                   "OverflowError on an infinite age (PG17 intervals can be infinite); /readyz's "
                   "catch-all then reports the drain as ready")
def test_an_infinite_age_is_stale_not_an_exception():
    s = {"chains": [], "halted": [], "oldest_pass_age_s": float("inf"), "error": None}
    assert drain_health.is_healthy(s)[0] is False


# ── /readyz decides 200/503 from both checks ───────────────────────────────

def _client(monkeypatch, conn_factory):
    from audit_service import api as api_mod
    monkeypatch.setattr(api_mod.db, "connect", lambda *_a, **_k: conn_factory())
    monkeypatch.delenv("FILEENGINE_MONITORING_ALLOW_IPS", raising=False)
    return TestClient(api_mod.create_app())


def test_readyz_is_503_when_the_database_is_down(monkeypatch):
    def down():
        raise OSError("connection refused")
    r = _client(monkeypatch, down).get("/readyz")
    assert r.status_code == 503
    body = r.json()
    assert body["ready"] is False and body["checks"]["db"] is False
    # The drain probe could not run either: unknown, not a second failure.
    assert body["checks"]["accountability_drain"] is True


def test_readyz_is_200_when_db_and_drain_are_healthy(monkeypatch):
    r = _client(monkeypatch, lambda: _Conn([_row("a", age=1.0)])).get("/readyz")
    assert r.status_code == 200 and r.json()["ready"] is True


def test_readyz_is_503_on_a_halted_chain_even_with_the_db_up(monkeypatch):
    r = _client(monkeypatch, lambda: _Conn([_row("a", halted="break", halted_seq=3)])).get("/readyz")
    assert r.status_code == 503
    body = r.json()
    assert body["checks"] == {"db": True, "accountability_drain": False}
    assert body["accountability_drain"]["halted"][0]["tenant"] == "a"
