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

"""S9: the Events tab's live feed must not flood the log it is watching.

The feed polls every 5 s and each poll wrote an audit_read row: 720 rows an hour
per open tab. Feed polls (`feed=1`) are now: the first per (user, tenant)
audited as usual, the rest within 10 minutes counted into ONE audit_read
`{kind: live_feed, polls: n, since, until}`. Searches and exports are unchanged.
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from audit_service import api as api_mod
from audit_service.api import create_app
from audit_service.config import Config
from audit_service.feed_audit import FeedAuditor

from .test_auth import SECRET, sign


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class Sink:
    def __init__(self):
        self.rows = []

    def __call__(self, user, tenant, action, detail):
        self.rows.append((user, tenant, action, detail))


def _feed(window_s=600):
    clock, sink = Clock(), Sink()
    return FeedAuditor(sink, window_s=window_s, clock=clock), clock, sink


def test_first_poll_is_audited_and_later_ones_are_counted():
    fa, clock, sink = _feed()
    assert fa.poll("alice", "acme", {"page_size": 30}) == "audited"
    for _ in range(10):
        clock.advance(5)
        assert fa.poll("alice", "acme", {"page_size": 30}) == "counted"
    assert len(sink.rows) == 1
    user, tenant, action, detail = sink.rows[0]
    assert (user, tenant, action) == ("alice", "acme", "audit_read")
    assert detail["feed"] is True and detail["page_size"] == 30


def test_next_poll_after_the_window_emits_one_summary_then_starts_again():
    fa, clock, sink = _feed()
    start = clock()
    fa.poll("alice", "acme", {})
    for _ in range(119):                    # 119 more polls, 5 s apart = 595 s
        clock.advance(5)
        fa.poll("alice", "acme", {})
    last = clock()
    clock.advance(10)                       # 605 s after the first: window closed
    assert fa.poll("alice", "acme", {}) == "audited"
    assert [r[2] for r in sink.rows] == ["audit_read", "audit_read", "audit_read"]
    summary = sink.rows[1][3]
    assert summary["kind"] == "live_feed"
    assert summary["polls"] == 119
    assert summary["since"] == FeedAuditor.iso(start)
    assert summary["until"] == FeedAuditor.iso(last)
    assert sink.rows[2][3]["feed"] is True  # the new window's first read


def test_a_window_with_no_further_polls_emits_no_summary():
    fa, clock, sink = _feed()
    fa.poll("alice", "acme", {})
    clock.advance(601)
    assert fa.flush_expired() == 0
    assert len(sink.rows) == 1


def test_windows_are_per_user_and_tenant():
    fa, clock, sink = _feed()
    assert fa.poll("alice", "acme", {}) == "audited"
    assert fa.poll("bob", "acme", {}) == "audited"
    assert fa.poll("alice", "other", {}) == "audited"
    assert fa.poll("alice", "acme", {}) == "counted"
    assert len(sink.rows) == 3


def test_expired_windows_are_flushed_by_a_sweep_and_by_anyone_s_poll():
    fa, clock, sink = _feed()
    fa.poll("alice", "acme", {})
    fa.poll("alice", "acme", {})
    fa.poll("alice", "acme", {})
    clock.advance(601)
    fa.poll("bob", "acme", {})              # someone else's poll sweeps alice's window
    kinds = [(r[0], r[3].get("kind"), r[3].get("polls")) for r in sink.rows]
    assert ("alice", "live_feed", 2) in kinds
    assert fa.flush_expired() == 0          # flushed once, not twice


def test_flush_all_on_shutdown_keeps_the_count():
    fa, clock, sink = _feed()
    fa.poll("alice", "acme", {})
    clock.advance(5)
    fa.poll("alice", "acme", {})
    assert fa.flush_all() == 1
    assert sink.rows[-1][3]["kind"] == "live_feed" and sink.rows[-1][3]["polls"] == 1
    assert fa.flush_all() == 0


def test_a_failing_emit_does_not_break_the_feed():
    clock = Clock()

    def bad(*_a):
        raise RuntimeError("redis down")
    fa = FeedAuditor(bad, clock=clock)
    assert fa.poll("alice", "acme", {}) == "audited"
    assert fa.poll("alice", "acme", {}) == "counted"


# ── through the route ───────────────────────────────────────────────────────

class _Pub:
    def __init__(self):
        self.calls = []

    def publish(self, **fields):
        self.calls.append(fields)
        return True


@pytest.fixture()
def app_and_pub(monkeypatch):
    seen = {}

    class _Conn:
        def close(self):
            pass

    def _query(conn, tenant, filters, *, page=0, page_size=100):
        seen["filters"] = dict(filters)
        return []

    monkeypatch.setattr(api_mod.db, "connect", lambda *_a, **_k: _Conn())
    monkeypatch.setattr(api_mod.queries, "query", _query)
    cfg = Config()
    cfg.jwt_secret = SECRET
    app = create_app(cfg)
    pub = app.state.publisher = _Pub()
    clock = Clock()
    app.state.feed_auditor.clock = clock
    return app, pub, clock, seen


def _hdr(user="alice"):
    return {"Authorization": "Bearer " + sign({"sub": user, "roles": {"acme": ["administrators"]},
                                                "exp": time.time() + 60})}


def _reads(pub):
    return [c for c in pub.calls if c["action"] == "audit_read"]


@pytest.mark.parametrize("flag", ["1", "true", "TRUE", "yes"])
def test_feed_polls_are_collapsed(app_and_pub, flag):
    app, pub, clock, seen = app_and_pub
    c = TestClient(app)
    for _ in range(5):
        r = c.get("/v1/audit/query", params={"tenant": "acme", "feed": flag, "page_size": 30},
                  headers=_hdr())
        assert r.status_code == 200
        clock.advance(5)
    assert len(_reads(pub)) == 1
    assert _reads(pub)[0]["detail"]["feed"] is True
    clock.advance(600)
    c.get("/v1/audit/query", params={"tenant": "acme", "feed": flag}, headers=_hdr())
    summaries = [x for x in _reads(pub) if x["detail"].get("kind") == "live_feed"]
    assert len(summaries) == 1 and summaries[0]["detail"]["polls"] == 4
    assert summaries[0]["actor"] == "alice" and summaries[0]["tenant"] == "acme"


def test_feed_excludes_audit_read_rows_server_side(app_and_pub):
    app, _pub, _clock, seen = app_and_pub
    TestClient(app).get("/v1/audit/query", params={"tenant": "acme", "feed": "1"}, headers=_hdr())
    assert seen["filters"]["exclude_actions"] == ["audit_read"]


@pytest.mark.parametrize("flag", [None, "0", "false", ""])
def test_ordinary_searches_are_each_audited_and_unfiltered(app_and_pub, flag):
    app, pub, _clock, seen = app_and_pub
    c = TestClient(app)
    params = {"tenant": "acme"}
    if flag is not None:
        params["feed"] = flag
    for _ in range(3):
        c.get("/v1/audit/query", params=params, headers=_hdr())
    assert len(_reads(pub)) == 3
    assert not seen["filters"].get("exclude_actions")
    assert all("feed" not in x["detail"] for x in _reads(pub))


def test_shutdown_flushes_the_pending_count(app_and_pub):
    app, pub, clock, _seen = app_and_pub
    with TestClient(app) as c:
        c.get("/v1/audit/query", params={"tenant": "acme", "feed": "1"}, headers=_hdr())
        clock.advance(5)
        c.get("/v1/audit/query", params={"tenant": "acme", "feed": "1"}, headers=_hdr())
        assert len(_reads(pub)) == 1
    summaries = [x for x in _reads(pub) if x["detail"].get("kind") == "live_feed"]
    assert len(summaries) == 1 and summaries[0]["detail"]["polls"] == 1
