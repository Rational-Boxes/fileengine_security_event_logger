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

"""Decision 1 (2026-12-30): a tenant name that arrives on a request is a tenant
only if it FULLY matches ``[a-z0-9_]+`` (a case variant lower-cased first,
ASCII only). Here that is the API ``tenant`` query parameter (400 otherwise)
and the ``tenant`` of a tenant-scoped queued envelope (refused, so the entry is
dead-lettered -- kept, never written to a rewritten schema)."""
from __future__ import annotations

import json
import uuid

import pytest
from fastapi.testclient import TestClient

from audit_service import api, auth
from audit_service.config import Config
from audit_service.envelope import InvalidEnvelope, parse_envelope
from audit_service.naming import schema_for_tenant, valid_tenant_name

from . import fuzz_util as fz
from .test_product_bugs_pinned import GOOD, _consumer, _FakeRedis, _payload

BAD = ["acme\n", "acme,ou=x", "ac me", "a-b", "a.b", "a\"b", "a\\b", "*", "é", "Kcme",
       "İ", "аcme", " acme", "acme ", "x" * 0]


def _oracle(v) -> bool:
    return (isinstance(v, str) and v.isascii() and len(v) > 0
            and all(c in "abcdefghijklmnopqrstuvwxyz0123456789_" for c in v.lower()))


@pytest.mark.parametrize("v", BAD + [None, 1, b"acme", ["acme"]])
def test_not_a_tenant_name(v):
    assert valid_tenant_name(v) == ""


@pytest.mark.parametrize("v,want", [("acme", "acme"), ("ACME", "acme"), ("T_1", "t_1"), ("0", "0")])
def test_a_tenant_name_lower_cased(v, want):
    assert valid_tenant_name(v) == want


def test_schema_for_tenant_still_mirrors_the_core_for_registry_names():
    """Registry-sourced names (the puller) keep the core's schema; only request
    names are held to the rule, before they get here."""
    assert schema_for_tenant("filenginetest-drive") == "tenant_filenginetestdrive"


# ── the queued envelope ───────────────────────────────────────────────────

@pytest.mark.parametrize("t", [t for t in BAD if t] + [7, ["acme"]])
def test_an_envelope_with_an_unusable_tenant_is_refused(t):
    with pytest.raises(InvalidEnvelope):
        parse_envelope({**GOOD, "tenant": t})


def test_an_envelope_tenant_case_variant_is_lower_cased():
    assert parse_envelope({**GOOD, "tenant": "ACME"}).tenant == "acme"


def test_a_global_envelope_keeps_its_tenant_column_as_data():
    row = parse_envelope({**GOOD, "scope": "global", "tenant": "filenginetest-drive"})
    assert row.scope == "global" and row.tenant == "filenginetest-drive"


def test_an_unusable_tenant_envelope_is_dead_lettered_not_lost(monkeypatch):
    written = []
    bad = {**GOOD, "event_id": str(uuid.uuid4()), "tenant": "acme,ou=evil"}
    fr = _FakeRedis([("1-0", _payload(bad)),
                     ("2-0", _payload({**GOOD, "event_id": str(uuid.uuid4())}))])
    c, src = _consumer(monkeypatch, fr, lambda conn, rows, heads: written.extend(rows))
    assert c.process(src) == 2
    assert [r.tenant for r in written] == ["acme"] and fr.pel == {}
    dead = fr.streams["s:dead"]
    assert len(dead) == 1 and "not a tenant name" in dead[0]["reason"]
    assert json.loads(dead[0]["payload"])["tenant"] == "acme,ou=evil"


def test_fuzz_envelope_tenant_matches_the_oracle():
    r = fz.rng("envelope_tenant_rule")
    alphabet = "abcXYZ019_-.,= +\\\x00\n\téKİаK*"
    for i in range(fz.iterations()):
        k = r.randrange(3)
        t = ("".join(r.choice(alphabet) for _ in range(r.randint(1, 12))) if k == 0
             else fz.nasty_value(r) if k == 1 else r.choice(["ACME", "a" * 5000, "acme\n"]))
        ctx = fz.where("envelope_tenant_rule", i, t)
        try:
            row = parse_envelope({**GOOD, "tenant": t})
        except InvalidEnvelope:
            assert not _oracle(t), ctx
            continue
        assert _oracle(t) and row.tenant == t.lower(), ctx


# ── the API tenant parameter ──────────────────────────────────────────────

def _client():
    app = api.create_app(Config())
    route = next(r for r in app.routes if getattr(r, "path", "") == "/v1/audit/verify")
    ident_dep = next(d.call for d in route.dependant.dependencies if d.call.__name__ == "identity")
    app.dependency_overrides[ident_dep] = lambda: auth.Identity(
        user="u", roles_by_tenant={"acme": ["administrators"]})
    return app, TestClient(app, raise_server_exceptions=False)


def _paths(app):
    out = []
    for r in app.routes:
        dep = getattr(r, "dependant", None)
        if dep and any(d.call is api.tenant_param for d in dep.dependencies):
            out.append((r.path, sorted(r.methods)[0]))
    return out


def test_every_tenant_query_parameter_goes_through_the_rule():
    app, _ = _client()
    assert len(_paths(app)) == 9


@pytest.mark.parametrize("bad", ["acme,ou=x", "a-b", "%0a", "Kcme", "a b"])
def test_an_unusable_tenant_parameter_is_a_400_on_every_route(bad):
    app, c = _client()
    for path, method in _paths(app):
        path = path.replace("{incident_id}", "1").replace("{rule_id}", "r")
        r = c.request(method, path, params={"tenant": bad}, json={})
        assert r.status_code == 400, (path, method, r.status_code, r.text)
        assert r.json()["detail"] == "tenant is not a valid tenant name"


def test_a_case_variant_tenant_parameter_is_lower_cased():
    assert api.tenant_param("ACME") == "acme"
    assert api.tenant_param(None) is None and api.tenant_param("") == "" and api.tenant_param("  ") == "  "
