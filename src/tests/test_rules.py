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

import pytest

from audit_service.rules import Rule, default_rules


def test_default_pack_present():
    ids = {r.id for r in default_rules()}
    assert {"brute_force_login", "brute_force_source_ip", "credential_guess",
            "bulk_exfiltration", "mass_delete"} <= ids
    # Defaults never ship as auto-disable (§11 — opt-in only).
    assert all(r.response in ("flag", "alert") for r in default_rules())


@pytest.mark.parametrize("bad", [
    {"severity": "huge"}, {"response": "nuke"}, {"group_by": "planet"}])
def test_rule_validation_rejects_bad_enums(bad):
    with pytest.raises(ValueError):
        Rule(id="x", description="d", category="auth", **bad)


def test_matches_primary():
    r = Rule(id="x", description="d", category="auth", action="login_failure", outcome="denied")
    assert r.matches_primary({"category": "auth", "action": "login_failure", "outcome": "denied"})
    assert not r.matches_primary({"category": "auth", "action": "login_success", "outcome": "ok"})
    assert not r.matches_primary({"category": "access", "action": "login_failure", "outcome": "denied"})


def test_key_for():
    r = Rule(id="x", description="d", category="auth", group_by="source_addr")
    assert r.key_for({"source_addr": "1.2.3.4"}) == "1.2.3.4"
    assert r.key_for({}) is None


def test_sequence_and_seal():
    r = Rule(id="x", description="d", category="auth", action="login_failure",
             then_action="login_success")
    assert r.is_sequence
    assert r.matches_seal({"category": "auth", "action": "login_success"})
    assert not r.matches_seal({"category": "auth", "action": "login_failure"})


def test_from_dict_ignores_unknown_keys():
    r = Rule.from_dict({"id": "x", "description": "d", "category": "auth",
                        "threshold": 3, "bogus": 1})
    assert r.threshold == 3 and r.category == "auth"


# --- share links (OUTSIDE_SHARE_LINKS §8.4) -------------------------------

def _rule(rule_id):
    return next(r for r in default_rules() if r.id == rule_id)


def test_the_lockout_rule_fires_on_the_first_event():
    """Threshold 1 on purpose.

    share_service emits share_link_locked only after it has ALREADY adjudicated
    a link as under attack — counted failures, weighted timing trips, locked the
    link. Waiting for a burst of these would mean two systems independently
    deciding what an attack looks like, and this one, without the per-link
    state, is the weaker judge.
    """
    r = _rule("share_link_brute_force")
    assert r.threshold == 1
    assert r.response == "alert" and r.severity == "serious"
    assert r.matches_primary({"category": "auth", "action": "share_link_locked",
                              "outcome": "denied"})


def test_the_lockout_rule_groups_per_link():
    """A share event's actor IS the link (`share:<link_uid>`), so grouping by
    actor is grouping by link without inventing a new dimension."""
    r = _rule("share_link_brute_force")
    assert r.group_by == "actor"
    assert r.key_for({"actor": "share:abc-123"}) == "share:abc-123"


def test_an_ordinary_share_denial_does_not_trip_the_lockout_rule():
    """A wrong code is routine — most of them are typos. Only the adjudicated
    lock is worth waking someone for."""
    r = _rule("share_link_brute_force")
    assert not r.matches_primary({"category": "access",
                                  "action": "share_link_denied",
                                  "outcome": "denied"})


def test_the_burst_rule_watches_the_source_not_the_link():
    """What the per-link lockout cannot see: denials spread thinly across MANY
    links from one source. Each link stays under its own threshold, so no
    lockout ever fires, and the source is the only dimension that sees it."""
    r = _rule("share_link_denial_burst")
    assert r.group_by == "source_addr"
    assert r.threshold > 1
    assert r.matches_primary({"category": "access", "action": "share_link_denied",
                              "outcome": "denied"})
    assert r.key_for({"source_addr": "203.0.113.7"}) == "203.0.113.7"


def test_share_rules_ship_within_the_no_auto_disable_policy():
    # Guard on the pack-wide invariant, restated for the new rules: an
    # unauthenticated door must not be able to disable an account.
    for rid in ("share_link_brute_force", "share_link_denial_burst"):
        assert _rule(rid).response in ("flag", "alert")


# ── S6: "any" from the form, and numeric fields ─────────────────────────────
# PLAN_security_and_function_gaps.md S6. The rule form sends '' for a field left
# on "any". Kept as '', a blank then_action made a sequence rule waiting for
# action '' and a blank action/outcome matched nothing: the rule never fired.

@pytest.mark.parametrize("blank", ["", "   ", "\t"])
@pytest.mark.parametrize("field", ["action", "outcome", "then_action", "distinct"])
def test_blank_optional_fields_mean_any(field, blank):
    r = Rule.from_dict({"id": "x", "description": "d", "category": "auth", field: blank})
    assert getattr(r, field) is None


def test_a_rule_saved_with_any_fields_fires():
    r = Rule.from_dict({"id": "x", "description": "d", "category": "auth",
                        "action": "login_failure", "outcome": "", "then_action": ""})
    assert not r.is_sequence
    assert r.matches_primary({"category": "auth", "action": "login_failure", "outcome": "denied"})


def test_blank_action_matches_every_action():
    r = Rule(id="x", description="d", category="auth", action="", outcome=" ")
    assert r.matches_primary({"category": "auth", "action": "anything", "outcome": "ok"})


@pytest.mark.parametrize("field", ["window_s", "threshold"])
@pytest.mark.parametrize("bad", [0, -1, "", "5", 2.5, None, True, False])
def test_numeric_fields_must_be_positive_ints(field, bad):
    with pytest.raises(ValueError, match=field):
        Rule.from_dict({"id": "x", "description": "d", "category": "auth", field: bad})


@pytest.mark.parametrize("bad", [-1, "", "5", 2.5, None, True, False])
def test_cooldown_must_be_a_whole_number(bad):
    with pytest.raises(ValueError, match="cooldown_s"):
        Rule.from_dict({"id": "x", "description": "d", "category": "auth", "cooldown_s": bad})


def test_a_zero_cooldown_is_valid_and_means_never_suppress():
    """0 was always accepted and stored; refusing it now would make the loader
    skip such a rule silently (rules_for logs and drops a bad definition)."""
    r = Rule.from_dict({"id": "x", "description": "d", "category": "auth", "cooldown_s": 0})
    assert r.cooldown_s == 0


def test_numeric_fields_accept_positive_ints():
    r = Rule.from_dict({"id": "x", "description": "d", "category": "auth",
                        "window_s": 1, "threshold": 1, "cooldown_s": 1})
    assert (r.window_s, r.threshold, r.cooldown_s) == (1, 1, 1)


def test_normalise_definition_only_touches_blank_fields():
    from audit_service.rules import normalise_definition
    d = {"id": "x", "description": " keep ", "category": "auth", "action": "",
         "outcome": "denied", "then_action": "  ", "extra": "kept"}
    out, changed = normalise_definition(d)
    assert out == {"id": "x", "description": " keep ", "category": "auth", "action": None,
                   "outcome": "denied", "then_action": None, "extra": "kept"}
    assert changed == {"action": ["", None], "then_action": ["  ", None]}
    again, changed2 = normalise_definition(out)
    assert again == out and changed2 == {}


# ── auto_disable constraints (PLAN_security_and_function_gaps.md Phase 2 S5 §3) ──

_AD = dict(id="x", description="d", category="access", action="read", outcome="ok",
           group_by="actor", response="auto_disable")


def test_auto_disable_on_an_actor_grouped_tenant_rule_is_valid():
    r = Rule(**_AD)
    assert r.response == "auto_disable"


@pytest.mark.parametrize("group_by", ["source_addr", "tenant"])
def test_auto_disable_needs_group_by_actor(group_by):
    # Grouped by address or tenant, "the actor" is whoever happened to send
    # the last event: an arbitrary user.
    with pytest.raises(ValueError, match="group_by"):
        Rule(**{**_AD, "group_by": group_by})


def test_auto_disable_needs_scope_tenant():
    with pytest.raises(ValueError, match="scope"):
        Rule(**{**_AD, "scope": "global", "audience": "deployment"})


@pytest.mark.parametrize("action", ["login_failure", None, "share_link_locked"])
def test_auto_disable_is_refused_for_auth_denied(action):
    # The actor of a denied auth event is the account being guessed at: the
    # victim. Disabling it hands an attacker a lock-out button.
    with pytest.raises(ValueError, match="auth"):
        Rule(**{**_AD, "category": "auth", "action": action, "outcome": "denied"})


def test_auto_disable_on_an_auth_rule_with_any_outcome_is_refused_too():
    # outcome "any" includes "denied".
    with pytest.raises(ValueError, match="auth"):
        Rule(**{**_AD, "category": "auth", "action": None, "outcome": None})


def test_auto_disable_on_auth_ok_is_allowed():
    # A success is the account's own action (e.g. a sequence sealed by
    # login_success is still refused, because its primary is denied).
    r = Rule(**{**_AD, "category": "auth", "action": "token_refresh", "outcome": "ok"})
    assert r.response == "auto_disable" and r.outcome == "ok"


def test_a_sequence_whose_primary_is_auth_denied_is_refused():
    with pytest.raises(ValueError, match="auth"):
        Rule(**{**_AD, "category": "auth", "action": "login_failure", "outcome": "denied",
                "then_action": "login_success"})


def test_the_same_shapes_are_fine_for_flag_and_alert():
    for resp in ("flag", "alert"):
        assert Rule(**{**_AD, "response": resp, "group_by": "source_addr"}).response == resp
        assert Rule(**{**_AD, "response": resp, "category": "auth",
                       "outcome": "denied"}).response == resp


def test_from_dict_refuses_an_invalid_auto_disable():
    with pytest.raises(ValueError):
        Rule.from_dict({**_AD, "group_by": "tenant"})
