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

from audit_service.enforcer import Enforcer, EnforcementResult
from audit_service.engine import RulesEngine
from audit_service.rules import Rule, default_rules


class Fakes:
    """One object serving as store + notifier + enforcer."""
    def __init__(self):
        self.recorded, self.alerts, self.mandatory, self.disabled = [], [], [], []

    def record(self, inc):
        self.recorded.append(inc)
        return len(self.recorded)          # the store's id for it

    def alert(self, inc):
        self.alerts.append(inc)

    def notify_admins_mandatory(self, inc):
        self.mandatory.append(inc)

    def suspend(self, *, tenant, subject, reason, incident_id):
        self.disabled.append((tenant, subject))
        return EnforcementResult("disabled", {"removed_roles": ["users"]})


def _engine(rules):
    f = Fakes()
    return RulesEngine(rules, store=f, notifier=f, enforcer=f), f


def _fail(actor, ts, ip="1.2.3.4", tenant="acme"):
    return {"category": "auth", "action": "login_failure", "outcome": "denied",
            "actor": actor, "source_addr": ip, "tenant": tenant, "ts": ts}


def _bf(**over):
    base = dict(id="bf", description="d", category="auth", action="login_failure",
                outcome="denied", group_by="actor", window_s=300, threshold=5,
                severity="serious", response="alert")
    base.update(over)
    return Rule(**base)


def test_brute_force_fires_and_emails():
    eng, f = _engine([_bf()])
    incs = []
    for i in range(5):
        incs += eng.feed(_fail("mallory", 1000 + i))
    assert len(incs) == 1 and incs[0].count == 5 and incs[0].action_taken == "alerted"
    assert len(f.alerts) == 1
    assert len(f.mandatory) == 1          # serious -> mandatory admin email


def test_below_threshold_no_incident():
    eng, f = _engine([_bf()])
    for i in range(4):
        eng.feed(_fail("m", 1000 + i))
    assert f.recorded == []


def test_group_isolation():
    eng, f = _engine([_bf()])
    for i in range(4):
        eng.feed(_fail("a", 1000 + i))
    for i in range(4):
        eng.feed(_fail("b", 1000 + i))
    assert f.recorded == []                # neither actor reached 5


def test_window_expiry():
    eng, f = _engine([_bf(window_s=300)])
    for i in range(5):
        eng.feed(_fail("m", 1000 + i * 100))   # spread over 400s > window
    assert f.recorded == []


def test_cooldown_is_one_incident_per_attack():
    eng, f = _engine([_bf(threshold=5, cooldown_s=1000)])
    for i in range(12):
        eng.feed(_fail("m", 1000 + i))
    assert len(f.recorded) == 1


def test_sequence_credential_guess():
    rule = _bf(id="cg", then_action="login_success", window_s=600, threshold=5)
    eng, f = _engine([rule])
    for i in range(5):
        eng.feed(_fail("m", 1000 + i))
    incs = eng.feed({"category": "auth", "action": "login_success", "outcome": "ok",
                     "actor": "m", "tenant": "acme", "ts": 1010})
    assert len(incs) == 1 and incs[0].rule_id == "cg"
    assert len(f.mandatory) == 1


def test_serious_flag_still_emails():
    eng, f = _engine([_bf(response="flag", severity="serious", threshold=2)])
    for i in range(2):
        eng.feed(_fail("m", 1000 + i))
    assert f.recorded[0].action_taken == "flagged"
    assert len(f.mandatory) == 1           # serious emails even in flag mode


def test_warn_flag_does_not_email():
    rule = Rule(id="md", description="d", category="mutate", action="soft_delete",
                group_by="actor", window_s=300, threshold=3, severity="warn", response="flag")
    eng, f = _engine([rule])
    for i in range(3):
        eng.feed({"category": "mutate", "action": "soft_delete", "actor": "m",
                  "tenant": "acme", "ts": 1000 + i})
    assert len(f.recorded) == 1 and f.mandatory == []


def test_default_pack_detects_brute_force():
    eng, f = _engine(default_rules())
    for i in range(5):
        eng.feed(_fail("m", 1000 + i))
    assert any(inc.rule_id == "brute_force_login" for inc in f.recorded)


# ── auto_disable (PLAN_security_and_function_gaps.md Phase 2 S5 §3) ─────────

def _reads(**over):
    """An auto_disable rule the contract permits: actor-grouped, tenant-scoped,
    not an auth-denied rule."""
    base = dict(id="exfil", description="A burst of reads", category="access",
                action="read", outcome="ok", group_by="actor", window_s=300,
                threshold=3, severity="warn", response="auto_disable")
    base.update(over)
    return Rule(**base)


def _read(actor, ts, tenant="acme"):
    return {"category": "access", "action": "read", "outcome": "ok",
            "actor": actor, "tenant": tenant, "ts": ts}


class _Store:
    def __init__(self, ids=True):
        self.recorded, self.updates, self._ids = [], [], ids

    def record(self, inc):
        self.recorded.append((inc.action_taken, dict(inc.detail)))
        return 77 if self._ids else None

    def update_outcome(self, incident_id, action_taken, detail):
        self.updates.append((incident_id, action_taken, detail))


class _Enf:
    def __init__(self, result=None, raises=None):
        self.calls, self.result, self.raises = [], result, raises

    def suspend(self, **kw):
        self.calls.append(kw)
        if self.raises:
            raise self.raises
        return self.result or EnforcementResult("disabled", {"removed_roles": ["users", "editors"]})


class _Notes:
    def __init__(self):
        self.seen = []

    def alert(self, inc):
        self.seen.append(inc.action_taken)

    def notify_admins_mandatory(self, inc):
        self.seen.append(inc.action_taken)


def _fire(rule=None, enforcer=None, store=None, notifier=None):
    store = store or _Store()
    eng = RulesEngine([rule or _reads()], store=store, notifier=notifier or _Notes(),
                      enforcer=enforcer)
    incs = []
    for i in range(3):
        incs += eng.feed(_read("mallory@example.com", 1000 + i))
    return incs, store


def test_auto_disable_suspends_the_group_key_in_the_tenant():
    e = _Enf()
    (inc,), store = _fire(enforcer=e)
    (call,) = e.calls
    assert call["subject"] == inc.group_key == "mallory@example.com"
    assert call["tenant"] == "acme"
    assert call["reason"] == "exfil: A burst of reads"
    assert call["incident_id"] == "77"           # the stored incident's id
    assert inc.action_taken == "disabled"
    assert inc.detail == {"removed_roles": ["users", "editors"]}


def test_the_incident_is_recorded_first_then_updated_with_the_outcome():
    (inc,), store = _fire(enforcer=_Enf())
    assert store.recorded == [("disable_pending", {})]
    assert store.updates == [(77, "disabled", {"removed_roles": ["users", "editors"]})]


def test_a_store_without_ids_still_enforces_with_a_null_incident_id():
    e = _Enf()
    (inc,), store = _fire(enforcer=e, store=_Store(ids=False))
    assert e.calls[0]["incident_id"] is None
    assert store.updates == []                   # nothing to update by
    assert inc.action_taken == "disabled"


@pytest.mark.parametrize("result", [
    EnforcementResult("disable_refused", {"refusal": "last_administrator"}),
    EnforcementResult("disable_failed", {"error": "http 503"}),
    EnforcementResult("disable_unavailable", {}),
])
def test_the_enforcers_outcome_is_the_incidents(result):
    (inc,), store = _fire(enforcer=_Enf(result=result))
    assert inc.action_taken == result.action_taken
    assert inc.detail == result.detail
    assert store.updates[0][1:] == (result.action_taken, result.detail)


def test_an_enforcer_that_raises_is_disable_failed():
    (inc,), _ = _fire(enforcer=_Enf(raises=RuntimeError("boom")))
    assert inc.action_taken == "disable_failed"
    assert "boom" in inc.detail["error"]


def test_no_enforcer_is_disable_unavailable_never_disabled():
    (inc,), _ = _fire(enforcer=None)
    assert inc.action_taken == "disable_unavailable"


def test_the_default_enforcer_class_is_unavailable():
    (inc,), _ = _fire(enforcer=Enforcer())
    assert inc.action_taken == "disable_unavailable"


def test_dry_run_would_disable_without_a_call():
    e = _Enf()
    (inc,), store = _fire(rule=_reads(dry_run=True), enforcer=e)
    assert e.calls == []
    assert inc.action_taken == "would_disable"
    assert store.recorded == [("would_disable", {})] and store.updates == []


def test_the_notifier_sees_the_final_outcome():
    n = _Notes()
    _fire(rule=_reads(severity="serious"), enforcer=_Enf(), notifier=n)
    assert n.seen == ["disabled"]


def test_a_rule_mutated_past_validation_is_never_enforced():
    # Defence in depth: the Rule refuses these shapes, but the engine checks
    # again before it removes anybody.
    rule = _reads()
    object.__setattr__(rule, "group_by", "source_addr")
    e = _Enf()
    eng = RulesEngine([rule], store=_Store(), notifier=_Notes(), enforcer=e)
    incs = []
    for i in range(3):
        ev = _read("mallory", 1000 + i)
        ev["source_addr"] = "1.2.3.4"
        incs += eng.feed(ev)
    assert e.calls == []
    assert incs[0].action_taken == "disable_failed"
    assert incs[0].detail["error"] == "rule is not enforceable"


def test_an_event_without_a_tenant_is_not_enforced():
    e = _Enf()
    eng = RulesEngine([_reads()], store=_Store(), notifier=_Notes(), enforcer=e)
    incs = []
    for i in range(3):
        incs += eng.feed(_read("mallory", 1000 + i, tenant=None))
    assert e.calls == []
    assert incs[0].action_taken == "disable_failed"
