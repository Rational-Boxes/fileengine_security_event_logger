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

"""auto_disable on the rules API and in the stored-rule loader (Phase 2 S5 §3).

No database: the rules store's connection is a fake that serves canned rows.
"""
from __future__ import annotations

import logging
import time

import pytest
from fastapi.testclient import TestClient

from audit_service import security
from audit_service.api import create_app
from audit_service.config import Config

from .test_auth import SECRET, sign


class _Cur:
    def __init__(self, rows):
        self._rows, self._last = rows, None

    def execute(self, sql, params=None):
        self._last = sql

    def fetchall(self):
        if self._last and "FROM public.security_rules" in self._last:
            return self._rows
        return []

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


class _Conn:
    closed = False

    def __init__(self, rows):
        self.rows = rows

    def cursor(self):
        return _Cur(self.rows)

    def commit(self):
        pass

    def close(self):
        pass


_GOOD = {"description": "reads", "category": "access", "action": "read", "outcome": "ok",
         "group_by": "actor", "window_s": 300, "threshold": 3, "severity": "warn",
         "response": "auto_disable"}
_BAD_GROUP = {**_GOOD, "group_by": "source_addr"}
_BAD_VICTIM = {**_GOOD, "category": "auth", "action": "login_failure", "outcome": "denied"}


def test_stored_invalid_auto_disable_rules_are_skipped_and_logged(caplog):
    rows = [("acme", "good", _GOOD, True),
            ("acme", "bad_group", _BAD_GROUP, True),
            ("*", "bad_victim", _BAD_VICTIM, True)]
    store = security.RulesStore(lambda: _Conn(rows))
    with caplog.at_level(logging.ERROR, logger="audit_service.security"):
        got = store.rules_for("acme")
    assert [r.id for r in got] == ["good"]
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "bad_group" in logged and "bad_victim" in logged


# ── capabilities ─────────────────────────────────────────────────────────────

@pytest.fixture()
def fake_store(monkeypatch):
    from audit_service import api as api_mod
    monkeypatch.setattr(api_mod.db, "connect", lambda _c: _Conn([]))


def _client(url="", secret=""):
    cfg = Config()
    cfg.jwt_secret = SECRET
    cfg.enforcer_url, cfg.enforcer_secret = url, secret
    app = create_app(cfg)

    class _Pub:
        def publish(self, **_f):
            return True
    app.state.publisher = _Pub()
    return TestClient(app)


def _hdr():
    tok = sign({"sub": "admin", "roles": {"acme": ["administrators"]}, "exp": time.time() + 60})
    return {"Authorization": f"Bearer {tok}"}


@pytest.mark.parametrize("url,secret,expected", [
    ("", "", False), ("http://ldap-manager:8093", "", False), ("", "s", False),
    ("http://ldap-manager:8093", "s", True)])
def test_get_rules_reports_whether_auto_disable_is_enforced(fake_store, url, secret, expected):
    r = _client(url, secret).get("/v1/security/rules?tenant=acme", headers=_hdr())
    assert r.status_code == 200, r.text
    assert r.json()["capabilities"] == {"auto_disable": expected}


def test_capabilities_follow_the_env_when_config_is_built_from_it(fake_store, monkeypatch):
    monkeypatch.setenv("AUDIT_ENFORCER_URL", "http://ldap-manager:8093")
    monkeypatch.setenv("AUDIT_ENFORCER_SECRET", "s")
    cfg = Config()
    cfg.jwt_secret = SECRET
    client = TestClient(create_app(cfg))
    r = client.get("/v1/security/rules?tenant=acme", headers=_hdr())
    assert r.json()["capabilities"]["auto_disable"] is True


def test_put_refuses_an_auto_disable_rule_that_breaks_the_constraints(fake_store):
    r = _client("http://lm", "s").put("/v1/security/rules?tenant=acme",
                                      json={"id": "x", **_BAD_VICTIM}, headers=_hdr())
    assert r.status_code == 400
    assert "auth" in r.json()["detail"]


def test_validate_replays_auto_disable_without_calling_anything(fake_store, monkeypatch):
    # The replay's no-op enforcer must satisfy the enforcer interface; the
    # engine reaching a real enforcer from a replay would suspend people.
    from audit_service import api as api_mod
    monkeypatch.setattr(api_mod.queries, "query_ascending",
                        lambda *_a, **_k: [{"category": "access", "action": "read",
                                            "outcome": "ok", "actor": "m", "ts": 1000 + i}
                                           for i in range(3)])
    calls = []
    monkeypatch.setattr("audit_service.enforcer.LdapManagerEnforcer.suspend",
                        lambda *a, **k: calls.append(k))
    r = _client("http://lm", "s").post("/v1/security/rules/validate?tenant=acme",
                                       json={"id": "x", **_GOOD}, headers=_hdr())
    assert r.status_code == 200, r.text
    assert r.json()["would_fire"] == 1
    assert calls == []
