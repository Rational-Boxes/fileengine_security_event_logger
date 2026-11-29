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

"""S8: `from` / `to` on query and export are ISO 8601; naive means UTC; junk is 400.

Unparseable bounds used to reach Postgres as strings and come back as a 500 (or
be read in the session's zone). Parsing happens before the database is touched,
so these run without one.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from audit_service import api as api_mod
from audit_service.api import create_app
from audit_service.config import Config
from audit_service.queries import parse_time_bound

from .test_auth import SECRET, sign


@pytest.mark.parametrize("value,expected", [
    ("2026-11-29T10:15:00Z", datetime(2026, 11, 29, 10, 15, tzinfo=timezone.utc)),
    ("2026-11-29T10:15:00+00:00", datetime(2026, 11, 29, 10, 15, tzinfo=timezone.utc)),
    ("2026-11-29T11:15:00+01:00", datetime(2026, 11, 29, 10, 15, tzinfo=timezone.utc)),
    # naive: UTC, documented
    ("2026-11-29T10:15", datetime(2026, 11, 29, 10, 15, tzinfo=timezone.utc)),
    ("2026-11-29T10:15:30.250", datetime(2026, 11, 29, 10, 15, 30, 250000, tzinfo=timezone.utc)),
    ("2026-11-29", datetime(2026, 11, 29, tzinfo=timezone.utc)),
    ("  2026-11-29T10:15:00Z ", datetime(2026, 11, 29, 10, 15, tzinfo=timezone.utc)),
])
def test_parse_time_bound(value, expected):
    got = parse_time_bound(value, "from")
    assert got == expected
    assert got.utcoffset() == timedelta(0)


@pytest.mark.parametrize("value", [None, "", "   "])
def test_blank_bound_is_no_bound(value):
    assert parse_time_bound(value, "from") is None


@pytest.mark.parametrize("value", ["yesterday", "2026-13-01", "29/11/2026", "2026-11-29T25:00",
                                   "1700000000"])
def test_unparseable_bound_raises_naming_the_param(value):
    with pytest.raises(ValueError, match="to"):
        parse_time_bound(value, "to")


def test_offset_is_kept_as_an_aware_instant():
    got = parse_time_bound("2026-11-29T11:15:00+01:00", "from")
    assert got.tzinfo is not None
    assert got.astimezone(timezone.utc).hour == 10


class _Reached(Exception):
    pass


def _client(monkeypatch):
    def _boom(*_a, **_k):
        raise _Reached()
    monkeypatch.setattr(api_mod.db, "connect", _boom)
    cfg = Config()
    cfg.jwt_secret = SECRET
    app = create_app(cfg)

    class _Pub:
        def publish(self, **_f):
            return True
    app.state.publisher = _Pub()
    return TestClient(app)


def _hdr():
    return {"Authorization": "Bearer " + sign({"sub": "a", "roles": {"acme": ["administrators"]},
                                                "exp": time.time() + 60})}


@pytest.mark.parametrize("path", ["/v1/audit/query", "/v1/audit/export"])
@pytest.mark.parametrize("param", ["from", "to"])
def test_bad_bound_is_400_before_the_database(monkeypatch, path, param):
    c = _client(monkeypatch)
    r = c.get(path, params={"tenant": "acme", param: "not-a-time"}, headers=_hdr())
    assert r.status_code == 400
    assert param in r.json()["detail"]


@pytest.mark.parametrize("path", ["/v1/audit/query", "/v1/audit/export"])
def test_good_bounds_reach_the_database(monkeypatch, path):
    c = _client(monkeypatch)
    with pytest.raises(_Reached):
        c.get(path, params={"tenant": "acme", "from": "2026-11-29T10:00:00+01:00",
                            "to": "2026-11-29T10:59:59.999"}, headers=_hdr())
