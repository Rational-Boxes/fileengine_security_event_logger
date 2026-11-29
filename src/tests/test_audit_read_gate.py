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

"""AUDIT_READ is per tenant, and `system_admin` from a tenant token is nothing.

PLAN_security_and_function_gaps.md S1 (step 4). A tenant administrator could
create a group called `system_admin` in their own tenant, and `has_audit_read`
honoured that name from the UNION of all the caller's tenants and for
`tenant=None` — so it read every other tenant's audit log and the deployment
security queue (verified on dev, 2026-11-29).

Every endpoint behind the gate is exercised through the real route. The
database is replaced by a connect() that raises `_PassedGate`: reaching it means
the caller got through AUDIT_READ, a 403 means it did not. No database needed.
"""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from audit_service import api as api_mod
from audit_service.api import create_app
from audit_service.auth import Identity, has_audit_read, is_reserved_role_name
from audit_service.config import Config

from .test_auth import SECRET, sign
from .test_console_session_tokens import CONSOLE, session
from .test_console_session_tokens import sign as console_sign

_KW = dict(admin_role="administrators", system_admin_role="system_admin",
           deployment_read_roles=("system_observer", "system_security"))


# ── the predicate ────────────────────────────────────────────────────────────

def test_system_admin_in_one_tenant_does_not_read_another():
    ident = Identity("mallory", {"a": ["system_admin"]})
    assert not has_audit_read(ident, "b", **_KW)


def test_system_admin_in_a_tenant_token_does_not_read_that_tenant_either():
    # A tenant's directory cannot confer system_admin at all: the name is
    # reserved, so it is stripped, not honoured "only for its own tenant".
    ident = Identity("mallory", {"a": ["system_admin"]})
    assert not has_audit_read(ident, "a", **_KW)


def test_system_admin_does_not_read_the_global_log():
    ident = Identity("mallory", {"a": ["system_admin", "administrators"]})
    assert not has_audit_read(ident, None, **_KW)


@pytest.mark.parametrize("tenant", ["", "   "])
def test_a_blank_tenant_is_cross_tenant_not_a_tenant(tenant):
    ident = Identity("mallory", {"": ["administrators"], "a": ["administrators"]})
    assert not has_audit_read(ident, tenant, **_KW)


def test_administrators_of_a_read_a():
    ident = Identity("alice", {"a": ["administrators"]})
    assert has_audit_read(ident, "a", **_KW)
    assert not has_audit_read(ident, "b", **_KW)
    assert not has_audit_read(ident, None, **_KW)


def test_derived_tenant_admin_alongside_administrators_still_reads():
    # The doors derive tenant_admin from administrators. Stripping the derived
    # name must not lose the administrators membership it came from.
    ident = Identity("alice", {"a": ["administrators", "tenant_admin"]})
    assert has_audit_read(ident, "a", **_KW)


def test_tenant_admin_alone_is_not_audit_read():
    # A literal tenant_admin group is a forgery (reserved name), and was never
    # the audit-reading role anyway.
    ident = Identity("mallory", {"a": ["tenant_admin"]})
    assert not has_audit_read(ident, "a", **_KW)


def test_deployment_reader_reads_every_tenant_and_global():
    ident = Identity("james", {}, deployment_roles=frozenset({"system_security"}))
    assert has_audit_read(ident, None, **_KW)
    assert has_audit_read(ident, "b", **_KW)


def test_deployment_role_names_in_a_tenant_token_confer_nothing():
    ident = Identity("mallory", {"a": ["system_security", "system_observer"]})
    assert not has_audit_read(ident, "a", **_KW)
    assert not has_audit_read(ident, None, **_KW)


@pytest.mark.parametrize("name,reserved", [
    ("system_admin", True), ("System_Admin", True), ("  system_admin ", True),
    ("system_anything", True), ("tenant_admin", True), ("TENANT_ADMIN", True),
    ("erasure_admin", True), ("accountability_reader", True),
    ("administrators", False), ("erasure_admins", False), ("editors", False),
    ("", False)])
def test_reserved_names_match_ldap_managers_rule(name, reserved):
    assert is_reserved_role_name(name) is reserved


# ── through every route behind the gate ─────────────────────────────────────

class _PassedGate(Exception):
    """db.connect was reached: the caller is past AUDIT_READ."""


def _boom(*_a, **_k):
    raise _PassedGate()


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(api_mod.db, "connect", _boom)
    cfg = Config()
    cfg.jwt_secret = SECRET
    cfg.deployment_jwt_secret = CONSOLE
    cfg.deployment_read_roles = ("system_observer", "system_security")
    app = create_app(cfg)

    class _Pub:
        def publish(self, **_f):
            return True
    app.state.publisher = _Pub()
    return TestClient(app)


_RULE = {"id": "r1", "description": "d", "category": "auth", "action": "login_failure",
         "outcome": "denied", "group_by": "actor", "window_s": 300, "threshold": 3,
         "severity": "warn", "response": "flag"}

# (method, path, per-tenant?, json body)
_ROUTES = [
    ("GET", "/v1/audit/query", True, None),
    ("GET", "/v1/audit/export", True, None),
    ("GET", "/v1/audit/verify", True, None),
    ("GET", "/v1/security/incidents", True, None),
    ("POST", "/v1/security/incidents/1/status", True, {"status": "acknowledged"}),
    ("GET", "/v1/security/rules", True, None),
    ("PUT", "/v1/security/rules", True, _RULE),
    ("DELETE", "/v1/security/rules/r1", True, None),
    ("POST", "/v1/security/rules/validate", True, _RULE),
    ("GET", "/v1/security/queue", False, None),
    ("GET", "/v1/security/queue/backlog", False, None),
    ("GET", "/v1/security/incidents/1/history", False, None),
    ("POST", "/v1/security/queue/transition", False, {"incident_id": 1, "state": "acknowledged"}),
]
_IDS = [f"{m} {p}" for m, p, _t, _b in _ROUTES]


def _call(client, method, path, tenant, body, token):
    params = {"tenant": tenant} if tenant is not None else {}
    return client.request(method, path, params=params, json=body,
                          headers={"Authorization": f"Bearer {token}"})


def _tenant_token(roles: dict) -> str:
    return sign({"sub": "mallory", "roles": roles, "exp": time.time() + 60})


def _passes(client, method, path, tenant, body, token) -> bool:
    try:
        r = _call(client, method, path, tenant, body, token)
    except _PassedGate:
        return True
    assert r.status_code == 403, (r.status_code, r.text)
    return False


@pytest.mark.parametrize("method,path,per_tenant,body", _ROUTES, ids=_IDS)
def test_system_admin_of_a_is_refused_for_b(client, method, path, per_tenant, body):
    tok = _tenant_token({"a": ["system_admin"]})
    assert not _passes(client, method, path, "b" if per_tenant else None, body, tok)


@pytest.mark.parametrize("method,path,per_tenant,body", _ROUTES, ids=_IDS)
def test_tenant_token_without_a_tenant_is_refused(client, method, path, per_tenant, body):
    tok = _tenant_token({"a": ["system_admin", "administrators"]})
    assert not _passes(client, method, path, None, body, tok)


@pytest.mark.parametrize("method,path,per_tenant,body",
                         [r for r in _ROUTES if r[2]], ids=[i for i, r in zip(_IDS, _ROUTES) if r[2]])
def test_administrators_of_a_are_admitted_for_a(client, method, path, per_tenant, body):
    tok = _tenant_token({"a": ["administrators"]})
    assert _passes(client, method, path, "a", body, tok)


@pytest.mark.parametrize("method,path,per_tenant,body", _ROUTES, ids=_IDS)
def test_the_console_session_is_admitted(client, method, path, per_tenant, body):
    tok = console_sign(session(), CONSOLE)
    assert _passes(client, method, path, None if not per_tenant else "b", body, tok)
    if per_tenant:
        assert _passes(client, method, path, None, body, tok)
