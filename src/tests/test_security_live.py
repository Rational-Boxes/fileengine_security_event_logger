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

"""Live tests for the security incident + rules stores and API (skipped if
Postgres is unreachable). Each test isolates its rows by a unique tenant scope."""
from __future__ import annotations

import os
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from audit_service import rules, security
from audit_service.api import create_app
from audit_service.config import Config
from audit_service.engine import Incident

from .test_auth import SECRET, sign

pytestmark = pytest.mark.live


@pytest.fixture()
def sec(pg_conn):
    security.ensure_tables(pg_conn)
    tenant = f"sec_it_{os.getpid()}_{uuid.uuid4().hex[:6]}"
    yield pg_conn, tenant
    with pg_conn.cursor() as cur:
        cur.execute("DELETE FROM public.security_incidents WHERE tenant = %s", (tenant,))
        cur.execute("DELETE FROM public.security_rules WHERE tenant = %s", (tenant,))
    pg_conn.commit()


def _incident(tenant):
    return Incident(rule_id="brute_force_login", tenant=tenant, group_by="actor",
                    group_key="mallory", severity="serious", response="alert", count=5,
                    window_s=300, actor="mallory", last_ts="2026-07-10T12:00:00Z",
                    dry_run=False, action_taken="alerted", description="brute force")


def test_incident_store_list_and_ack(sec):
    conn, tenant = sec
    security.PgIncidentStore(lambda: conn).record(_incident(tenant))
    rows = security.list_incidents(conn, tenant)
    assert len(rows) == 1 and rows[0]["rule_id"] == "brute_force_login" and rows[0]["status"] == "open"
    assert security.set_incident_status(conn, rows[0]["id"], "acknowledged")
    assert security.list_incidents(conn, tenant, status="open") == []
    assert len(security.list_incidents(conn, tenant, status="acknowledged")) == 1


def test_record_returns_the_id_and_update_outcome_sets_action_and_detail(sec):
    # Phase 2 S5 §3: the incident is stored first (its id goes to ldap_manager
    # as incident_id), then updated with what the enforcer did.
    conn, tenant = sec
    store = security.PgIncidentStore(lambda: conn)
    inc = _incident(tenant)
    inc.response, inc.action_taken = "auto_disable", "disable_pending"
    iid = store.record(inc)
    assert isinstance(iid, int)
    (row,) = security.list_incidents(conn, tenant)
    assert row["id"] == iid and row["action_taken"] == "disable_pending" and row["detail"] == {}
    store.update_outcome(iid, "disabled", {"removed_roles": ["users", "editors"]})
    (row,) = security.list_incidents(conn, tenant)
    assert row["action_taken"] == "disabled"
    assert row["detail"] == {"removed_roles": ["users", "editors"]}


def test_record_stores_a_detail_given_up_front(sec):
    conn, tenant = sec
    inc = _incident(tenant)
    inc.detail = {"refusal": "last_administrator"}
    security.PgIncidentStore(lambda: conn).record(inc)
    (row,) = security.list_incidents(conn, tenant)
    assert row["detail"] == {"refusal": "last_administrator"}


def test_api_rules_carry_capabilities(sec):
    _conn, tenant = sec
    r = _client().get(f"/v1/security/rules?tenant={tenant}",
                      headers={"Authorization": f"Bearer {_tok(tenant)}"})
    assert r.status_code == 200
    assert set(r.json()["capabilities"]) == {"auto_disable"}


def test_rules_seed_override_disable_delete(sec):
    conn, tenant = sec
    store = security.RulesStore(lambda: conn)
    # Derived, not a literal: this asserts "seeding installs every default",
    # which is the actual property. A hardcoded count instead fails every time
    # a rule is ADDED — a false alarm that teaches people to bump the number
    # without reading why it moved.
    assert store.seed_defaults(tenant) == len(rules.default_rules())
    assert any(r.id == "brute_force_login" for r in store.rules_for(tenant))
    # tenant override lowers the threshold
    store.upsert_rule(tenant, {"id": "brute_force_login", "description": "d", "category": "auth",
                               "action": "login_failure", "outcome": "denied", "group_by": "actor",
                               "window_s": 300, "threshold": 3, "severity": "serious", "response": "alert"})
    bf = next(r for r in store.rules_for(tenant) if r.id == "brute_force_login")
    assert bf.threshold == 3
    # disabling drops it from the effective set
    store.upsert_rule(tenant, {"id": "brute_force_login", "description": "d", "category": "auth", "enabled": False})
    assert not any(r.id == "brute_force_login" for r in store.rules_for(tenant))
    assert store.delete_rule(tenant, "mass_delete")


class _FakePub:
    def __init__(self):
        self.calls = []

    def publish(self, **f):
        self.calls.append(f)
        return True


def _client():
    cfg = Config()
    cfg.jwt_secret = SECRET
    app = create_app(cfg)
    app.state.publisher = _FakePub()
    return TestClient(app)


def _tok(tenant):
    return sign({"sub": "admin", "roles": {tenant: ["administrators"]}, "exp": time.time() + 300})


def test_api_rules_seed_and_edit(sec):
    _conn, tenant = sec
    client = _client()
    hdr = {"Authorization": f"Bearer {_tok(tenant)}"}
    # GET seeds the global defaults and returns the effective set
    r = client.get(f"/v1/security/rules?tenant={tenant}", headers=hdr)
    assert r.status_code == 200
    assert any(x["id"] == "brute_force_login" for x in r.json()["effective"])
    # PUT a tenant override, then confirm it wins
    rule = {"id": "brute_force_login", "description": "d", "category": "auth", "action": "login_failure",
            "outcome": "denied", "group_by": "actor", "window_s": 300, "threshold": 2,
            "severity": "serious", "response": "alert"}
    assert client.put(f"/v1/security/rules?tenant={tenant}", json=rule, headers=hdr).status_code == 200
    eff = client.get(f"/v1/security/rules?tenant={tenant}", headers=hdr).json()["effective"]
    assert next(x for x in eff if x["id"] == "brute_force_login")["threshold"] == 2
    # bad rule -> 400; non-admin -> 403
    assert client.put(f"/v1/security/rules?tenant={tenant}", json={"id": "x", "description": "d",
                      "category": "auth", "severity": "nope"}, headers=hdr).status_code == 400
    bad = sign({"sub": "bob", "roles": {tenant: ["editors"]}, "exp": time.time() + 300})
    assert client.get(f"/v1/security/rules?tenant={tenant}",
                      headers={"Authorization": f"Bearer {bad}"}).status_code == 403


def test_api_incidents_empty(sec):
    _conn, tenant = sec
    r = _client().get(f"/v1/security/incidents?tenant={tenant}",
                      headers={"Authorization": f"Bearer {_tok(tenant)}"})
    assert r.status_code == 200 and r.json()["incidents"] == []


def test_api_validate_against_history(pg_conn, audit_schema):
    # seed some login_failure events in the tenant's audit_log, then validate a
    # threshold=3 brute-force rule -> should fire once (5 failures for one actor).
    from audit_service.envelope import parse_envelope
    from audit_service.writer import write_batch
    rows = [parse_envelope({"event_id": str(uuid.uuid4()), "ts": f"2026-07-10T12:00:0{i}Z",
                            "tenant": audit_schema, "category": "auth", "action": "login_failure",
                            "outcome": "denied", "actor": "mallory"}) for i in range(5)]
    write_batch(pg_conn, rows, {})
    pg_conn.commit()
    client = _client()
    rule = {"id": "bf", "description": "d", "category": "auth", "action": "login_failure",
            "outcome": "denied", "group_by": "actor", "window_s": 300, "threshold": 3,
            "severity": "warn", "response": "flag"}
    r = client.post(f"/v1/security/rules/validate?tenant={audit_schema}", json=rule,
                    headers={"Authorization": f"Bearer {_tok(audit_schema)}"})
    assert r.status_code == 200
    body = r.json()
    assert body["events_examined"] == 5 and body["would_fire"] == 1


# ── S6: what put_rule stores, and the stored-rules normaliser ───────────────

def test_put_rule_stores_the_normalised_rule(sec):
    conn, tenant = sec
    client = _client()
    hdr = {"Authorization": f"Bearer {_tok(tenant)}"}
    body = {"id": "any_rule", "description": "d", "category": "auth", "action": "login_failure",
            "outcome": "", "then_action": "", "window_s": 60, "threshold": 2,
            "severity": "warn", "response": "flag", "unknown_key": "dropped"}
    assert client.put(f"/v1/security/rules?tenant={tenant}", json=body, headers=hdr).status_code == 200
    stored = next(r for r in security.RulesStore(lambda: conn).list_rules(tenant)
                  if r["rule_id"] == "any_rule")["definition"]
    assert stored["outcome"] is None and stored["then_action"] is None
    assert "unknown_key" not in stored
    assert stored["cooldown_s"] == 300          # the parsed Rule, defaults filled


@pytest.mark.parametrize("field,value", [("threshold", 0), ("window_s", ""), ("cooldown_s", -5)])
def test_put_rule_refuses_bad_numbers_with_400(sec, field, value):
    _conn, tenant = sec
    body = {"id": "bad", "description": "d", "category": "auth", field: value}
    r = _client().put(f"/v1/security/rules?tenant={tenant}", json=body,
                      headers={"Authorization": f"Bearer {_tok(tenant)}"})
    assert r.status_code == 400 and field in r.json()["detail"]


def _raw_insert(conn, tenant, rid, definition):
    import json as _json
    with conn.cursor() as cur:
        cur.execute("INSERT INTO public.security_rules (tenant, rule_id, definition, enabled, updated_at) "
                    "VALUES (%s,%s,%s::jsonb,true,now())", (tenant, rid, _json.dumps(definition)))
    conn.commit()


def test_normalise_stored_rules_lists_then_applies_idempotently(sec):
    conn, tenant = sec
    _raw_insert(conn, tenant, "dead", {"id": "dead", "description": "d", "category": "auth",
                                       "action": "login_failure", "outcome": "", "then_action": ""})
    _raw_insert(conn, tenant, "fine", {"id": "fine", "description": "d", "category": "auth",
                                       "action": "login_failure"})
    _raw_insert(conn, tenant, "broken", {"id": "broken", "description": "d", "category": "auth",
                                         "action": "", "threshold": 0})

    listed = [r for r in security.normalise_stored_rules(conn, apply=False, tenant=tenant) if r["tenant"] == tenant]
    by_id = {r["rule_id"]: r for r in listed}
    assert set(by_id) == {"dead", "broken"}
    assert by_id["dead"]["changes"] == {"outcome": ["", None], "then_action": ["", None]}
    assert by_id["dead"]["error"] is None
    assert "threshold" in by_id["broken"]["error"]
    # listing is read-only
    raw = {r["rule_id"]: r["definition"] for r in security.RulesStore(lambda: conn).list_rules(tenant)}
    assert raw["dead"]["outcome"] == ""

    applied = [r for r in security.normalise_stored_rules(conn, apply=True, tenant=tenant) if r["tenant"] == tenant]
    assert {r["rule_id"] for r in applied if r["applied"]} == {"dead"}
    raw = {r["rule_id"]: r["definition"] for r in security.RulesStore(lambda: conn).list_rules(tenant)}
    assert raw["dead"]["outcome"] is None and raw["dead"]["then_action"] is None
    assert raw["broken"]["action"] == ""        # an invalid rule is reported, never rewritten

    again = [r for r in security.normalise_stored_rules(conn, apply=True, tenant=tenant) if r["tenant"] == tenant]
    assert {r["rule_id"] for r in again} == {"broken"}
    # scoped: another tenant's rows are not even looked at
    assert security.normalise_stored_rules(conn, apply=False, tenant=tenant + "_none") == []


# ── S7: validate replays the NEWEST rows, and sequence rules see their seal ──

def _seed_auth(conn, tenant, events):
    from audit_service.envelope import parse_envelope
    from audit_service.writer import write_batch
    rows = [parse_envelope({"event_id": str(uuid.uuid4()), "ts": ts, "tenant": tenant,
                            "category": "auth", "action": action, "outcome": outcome,
                            "actor": actor}) for ts, action, outcome, actor in events]
    write_batch(conn, rows, {})
    conn.commit()


def test_validate_credential_guess_sequence_fires(pg_conn, audit_schema):
    import dataclasses
    events = [(f"2026-07-10T12:00:0{i}Z", "login_failure", "denied", "mallory") for i in range(5)]
    events.append(("2026-07-10T12:00:09Z", "login_success", "ok", "mallory"))
    _seed_auth(pg_conn, audit_schema, events)
    rule = dataclasses.asdict(next(r for r in rules.default_rules() if r.id == "credential_guess"))
    r = _client().post(f"/v1/security/rules/validate?tenant={audit_schema}", json=rule,
                       headers={"Authorization": f"Bearer {_tok(audit_schema)}"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["would_fire"] >= 1
    assert body["events_examined"] == 6           # both actions fetched, no outcome filter
    assert body["from_ts"].startswith("2026-07-10T12:00:00")
    assert body["to_ts"].startswith("2026-07-10T12:00:09")


def test_validate_replays_the_newest_events_not_the_oldest(pg_conn, audit_schema):
    old = [(f"2026-07-01T09:00:0{i}Z", "login_failure", "denied", "old") for i in range(5)]
    new = [(f"2026-07-10T12:00:0{i}Z", "login_failure", "denied", "new") for i in range(3)]
    _seed_auth(pg_conn, audit_schema, old + new)
    cfg = Config()
    cfg.jwt_secret = SECRET
    cfg.validate_replay_limit = 3
    app = create_app(cfg)
    app.state.publisher = _FakePub()
    rule = {"id": "bf", "description": "d", "category": "auth", "action": "login_failure",
            "outcome": "denied", "group_by": "actor", "window_s": 300, "threshold": 3,
            "severity": "warn", "response": "flag"}
    r = TestClient(app).post(f"/v1/security/rules/validate?tenant={audit_schema}", json=rule,
                             headers={"Authorization": f"Bearer {_tok(audit_schema)}"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["events_examined"] == 3 and body["limit"] == 3
    assert body["from_ts"].startswith("2026-07-10T12:00:00")
    assert body["to_ts"].startswith("2026-07-10T12:00:02")
    assert body["would_fire"] == 1                # the 3 newest, all actor "new"


def test_validate_with_no_history_reports_an_empty_span(pg_conn, audit_schema):
    rule = {"id": "bf", "description": "d", "category": "auth", "action": "login_failure",
            "severity": "warn", "response": "flag"}
    body = _client().post(f"/v1/security/rules/validate?tenant={audit_schema}", json=rule,
                          headers={"Authorization": f"Bearer {_tok(audit_schema)}"}).json()
    assert body == {"would_fire": 0, "events_examined": 0, "from_ts": None, "to_ts": None,
                    "limit": 5000}


# ── F14: a switched-off rule stays listed; resetting a built-in is not a 404 ──

_BF = {"id": "brute_force_login", "description": "d", "category": "auth", "action": "login_failure",
       "outcome": "denied", "group_by": "actor", "window_s": 300, "threshold": 2,
       "severity": "serious", "response": "alert"}


def _listed(client, tenant, hdr):
    return {x["rule"]["id"]: x for x in
            client.get(f"/v1/security/rules?tenant={tenant}", headers=hdr).json()["listed"]}


def test_a_switched_off_rule_is_still_listed_as_off(sec):
    _conn, tenant = sec
    client, hdr = _client(), {"Authorization": f"Bearer {_tok(tenant)}"}
    assert client.put(f"/v1/security/rules?tenant={tenant}", json={**_BF, "enabled": False},
                      headers=hdr).status_code == 200
    body = client.get(f"/v1/security/rules?tenant={tenant}", headers=hdr).json()
    assert not any(x["id"] == "brute_force_login" for x in body["effective"])   # the engine skips it
    row = {x["rule"]["id"]: x for x in body["listed"]}["brute_force_login"]
    assert row["enabled"] is False and row["origin"] == "override"
    # ...and switching it back on works from the same row.
    assert client.put(f"/v1/security/rules?tenant={tenant}", json={**_BF, "enabled": True},
                      headers=hdr).status_code == 200
    assert _listed(client, tenant, hdr)["brute_force_login"]["enabled"] is True


def test_every_rule_says_where_it_came_from(sec):
    _conn, tenant = sec
    client, hdr = _client(), {"Authorization": f"Bearer {_tok(tenant)}"}
    custom = {**_BF, "id": f"custom_{uuid.uuid4().hex[:6]}"}
    client.put(f"/v1/security/rules?tenant={tenant}", json=_BF, headers=hdr)
    client.put(f"/v1/security/rules?tenant={tenant}", json=custom, headers=hdr)
    listed = _listed(client, tenant, hdr)
    assert listed["brute_force_login"]["origin"] == "override"
    assert listed[custom["id"]]["origin"] == "custom"
    assert listed["mass_delete"]["origin"] == "builtin"
    assert len(listed) == len({r.id for r in rules.default_rules()} | {custom["id"]})


def test_resetting_an_override_returns_to_the_built_in(sec):
    _conn, tenant = sec
    client, hdr = _client(), {"Authorization": f"Bearer {_tok(tenant)}"}
    client.put(f"/v1/security/rules?tenant={tenant}", json=_BF, headers=hdr)
    assert client.delete(f"/v1/security/rules/brute_force_login?tenant={tenant}",
                         headers=hdr).status_code == 200
    assert _listed(client, tenant, hdr)["brute_force_login"]["origin"] == "builtin"


def test_resetting_an_untouched_built_in_is_409_not_404(sec):
    _conn, tenant = sec
    client, hdr = _client(), {"Authorization": f"Bearer {_tok(tenant)}"}
    client.get(f"/v1/security/rules?tenant={tenant}", headers=hdr)   # seeds the defaults
    r = client.delete(f"/v1/security/rules/mass_delete?tenant={tenant}", headers=hdr)
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "builtin_unchanged"


def test_deleting_an_unknown_rule_is_still_404(sec):
    _conn, tenant = sec
    client, hdr = _client(), {"Authorization": f"Bearer {_tok(tenant)}"}
    assert client.delete(f"/v1/security/rules/no_such_rule?tenant={tenant}",
                         headers=hdr).status_code == 404


# ── F16: an incident grouped by source address finds its own events ───────────

def _seed_from(conn, tenant, events):
    from audit_service.envelope import parse_envelope
    from audit_service.writer import write_batch
    rows = [parse_envelope({"event_id": str(uuid.uuid4()), "ts": ts, "tenant": tenant,
                            "category": "auth", "action": "login_failure", "outcome": "denied",
                            "actor": actor, "source_addr": addr}) for ts, actor, addr in events]
    write_batch(conn, rows, {})
    conn.commit()


def test_the_audit_query_filters_by_source_address(pg_conn, audit_schema):
    _seed_from(pg_conn, audit_schema, [
        ("2026-07-10T12:00:01Z", "a", "203.0.113.9"),
        ("2026-07-10T12:00:02Z", "b", "203.0.113.9"),
        ("2026-07-10T12:00:03Z", "c", "198.51.100.4"),
    ])
    hdr = {"Authorization": f"Bearer {_tok(audit_schema)}"}
    r = _client().get(f"/v1/audit/query?tenant={audit_schema}&source_addr=203.0.113.9", headers=hdr)
    assert r.status_code == 200, r.text
    assert sorted(x["actor"] for x in r.json()["rows"]) == ["a", "b"]


def test_the_export_takes_the_same_source_address_filter(pg_conn, audit_schema):
    _seed_from(pg_conn, audit_schema, [
        ("2026-07-10T12:00:01Z", "a", "203.0.113.9"),
        ("2026-07-10T12:00:03Z", "c", "198.51.100.4"),
    ])
    hdr = {"Authorization": f"Bearer {_tok(audit_schema)}"}
    r = _client().get(f"/v1/audit/export?tenant={audit_schema}&source_addr=198.51.100.4", headers=hdr)
    assert r.status_code == 200
    lines = [ln for ln in r.text.splitlines() if ln.strip()]
    assert len(lines) == 1 and '"c"' in lines[0]
