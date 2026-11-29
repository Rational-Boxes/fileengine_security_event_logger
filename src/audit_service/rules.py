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

"""Security rule DSL + the system-default rule pack (usage_logging §11).

A rule is deterministic: a ``when`` match (category / optional action / optional
outcome) counted in a sliding ``window_s`` grouped by ``group_by`` (actor,
source_addr, or tenant); when the count reaches ``threshold`` it fires with a
``severity`` and a graduated ``response``. A ``then`` action turns it into a
sequence rule (e.g. login_failure ×k *then* login_success = a successful guess).

Rules are data (dicts / JSON), so the console's guided builder and raw-DSL editor
produce the same shape. Defaults ship in ``flag``/``alert`` — auto-disable is an
explicit opt-in (§11).
"""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("info", "warn", "serious", "critical")
RESPONSES = ("flag", "alert", "auto_disable")
GROUP_BYS = ("actor", "source_addr", "tenant")

#: Which windows a rule counts in. §3.5.
#:
#: "tenant" keys windows per tenant, which is what every rule did and is right
#: for a rule a tenant administrator acts on. "global" drops the tenant from the
#: key so a source accumulates across the whole platform — the shape that is
#: invisible to every tenant individually: one source hitting ten tenants four
#: times each trips no per-tenant threshold of five, and there is then no
#: incident anywhere for a cross-tenant view to aggregate.
SCOPES = ("tenant", "global")

#: Who an incident is for. §3.
#:
#: A global rule is inherently deployment-audience: a tenant has no standing to
#: see a count that includes other tenants' events, and the incident itself
#: would disclose that they exist. That is enforced rather than documented —
#: see Rule.__post_init__.
AUDIENCES = ("tenant", "deployment")

#: Fields a rule may count DISTINCT values of, instead of counting events.
DISTINCTS = ("tenant", "actor", "source_addr")

#: Optional match fields where a blank string means "any" (S6). The rule form
#: sends '' for a field left on "any"; kept as '', a blank then_action made a
#: sequence rule waiting for action '' and a blank action/outcome matched
#: nothing — the rule was silently dead.
OPTIONAL_FIELDS = ("action", "outcome", "then_action", "distinct")

#: Numeric fields and the least each may be. A cooldown of 0 means "never
#: suppress a re-fire"; it was always accepted, so refusing it now would make the
#: loader drop such a stored rule silently.
POSITIVE_INT_FIELDS = ("window_s", "threshold", "cooldown_s")
MIN_INT = {"window_s": 1, "threshold": 1, "cooldown_s": 0}


def _blank(v) -> bool:
    return isinstance(v, str) and not v.strip()


def normalise_definition(d: dict) -> tuple[dict, dict]:
    """A stored/posted rule dict with blank optional fields set to None.

    Returns ``(normalised, changes)`` where ``changes`` maps each field touched
    to ``[old, new]``. Only blank strings in OPTIONAL_FIELDS are touched;
    everything else, unknown keys included, is left as it was, so applying it
    twice changes nothing the second time.
    """
    out = dict(d)
    changes = {}
    for f in OPTIONAL_FIELDS:
        if f in out and _blank(out[f]):
            changes[f] = [out[f], None]
            out[f] = None
    return out, changes


# Severities at/above this trigger the mandatory admin email (§11).
SERIOUS = ("serious", "critical")


@dataclass
class Rule:
    id: str
    description: str
    category: str                    # match event category, e.g. "auth"
    group_by: str = "actor"          # window key dimension
    window_s: int = 300
    threshold: int = 5
    action: str | None = None        # match action, None = any
    outcome: str | None = None       # match outcome, None = any
    then_action: str | None = None   # sequence seal action (same group key), None = threshold rule
    severity: str = "warn"
    response: str = "flag"
    dry_run: bool = False
    cooldown_s: int = 300            # suppress re-firing the same group for this long
    enabled: bool = True
    scope: str = "tenant"            # tenant | global — §3.5
    audience: str = "tenant"         # tenant | deployment — §3
    distinct: str | None = None      # count distinct values of this field, not events — §3.6

    def __post_init__(self):
        for f in OPTIONAL_FIELDS:
            if _blank(getattr(self, f)):
                setattr(self, f, None)
        for f in POSITIVE_INT_FIELDS:
            v = getattr(self, f)
            # bool is an int in Python; True is not a window length.
            least = MIN_INT[f]
            if isinstance(v, bool) or not isinstance(v, int) or v < least:
                raise ValueError(f"{f} must be a whole number of at least {least}, not {v!r}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity: {self.severity!r}")
        if self.response not in RESPONSES:
            raise ValueError(f"bad response: {self.response!r}")
        if self.group_by not in GROUP_BYS:
            raise ValueError(f"bad group_by: {self.group_by!r}")
        if self.scope not in SCOPES:
            raise ValueError(f"bad scope: {self.scope!r}")
        if self.audience not in AUDIENCES:
            raise ValueError(f"bad audience: {self.audience!r}")
        if self.distinct is not None and self.distinct not in DISTINCTS:
            raise ValueError(f"bad distinct: {self.distinct!r}")
        if self.distinct is not None and self.distinct == self.group_by:
            # Counting distinct values of the field you grouped by always yields
            # 1. A rule shaped like this never fires and would sit in the pack
            # looking like cover.
            raise ValueError(
                f"distinct={self.distinct!r} equals group_by; that counts to 1 forever")
        if self.scope == "global" and self.audience != "deployment":
            # Not a style preference. A global incident carries a count spanning
            # tenants; showing it to one tenant discloses that the others exist.
            raise ValueError(
                f"a global rule must have audience='deployment', not {self.audience!r}")
        if self.distinct is not None and self.is_sequence:
            raise ValueError("a sequence rule cannot also count distinct values")
        problem = self.auto_disable_problem()
        if problem:
            raise ValueError(problem)

    def auto_disable_problem(self) -> str | None:
        """Why this rule may not remove anybody, or None (Phase 2 S5 §3).

        auto_disable suspends the incident's group key, so the group key must
        BE a person (group_by=actor) in ONE tenant (scope=tenant). And never
        for an auth rule that can count denials: the actor of a denied auth
        event is the account being guessed at — the victim — so enforcing it
        would hand an attacker a lock-out button. An auth rule with outcome
        "any" counts denials too, so it is refused as well.
        """
        if self.response != "auto_disable":
            return None
        if self.group_by != "actor":
            return (f"auto_disable needs group_by='actor', not {self.group_by!r}: "
                    "grouped any other way, the person removed would be arbitrary")
        if self.scope != "tenant":
            return (f"auto_disable needs scope='tenant', not {self.scope!r}: "
                    "a person is removed from one workspace")
        if self.category == "auth" and self.outcome in (None, "denied"):
            return ("auto_disable is refused for category='auth' with outcome='denied' "
                    "(or any): the actor of a denied sign-in is the account under attack")
        return None

    @property
    def is_sequence(self) -> bool:
        return self.then_action is not None

    @property
    def is_fanout(self) -> bool:
        """Counts distinct values rather than events (§3.6)."""
        return self.distinct is not None

    def distinct_value(self, ev: dict) -> str | None:
        """The value whose distinctness this rule counts, for one event."""
        if self.distinct is None:
            return None
        val = ev.get(self.distinct)
        return str(val) if val else None

    def matches_primary(self, ev: dict) -> bool:
        return (ev.get("category") == self.category
                and (self.action is None or ev.get("action") == self.action)
                and (self.outcome is None or ev.get("outcome") == self.outcome))

    def matches_seal(self, ev: dict) -> bool:
        return self.is_sequence and ev.get("category") == self.category \
            and ev.get("action") == self.then_action

    def key_for(self, ev: dict) -> str | None:
        val = ev.get(self.group_by)
        return str(val) if val else None

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        allowed = {f.name for f in fields_of(cls)}
        return cls(**{k: v for k, v in d.items() if k in allowed})


def fields_of(cls):
    import dataclasses
    return dataclasses.fields(cls)


def default_rules() -> list[Rule]:
    """Conservative system defaults (§11). All flag/alert — auto-disable is opt-in."""
    return [
        Rule(id="brute_force_login",
             description="Repeated login failures for one identity (brute force).",
             category="auth", action="login_failure", outcome="denied",
             group_by="actor", window_s=300, threshold=5,
             severity="serious", response="alert"),
        Rule(id="brute_force_source_ip",
             description="Repeated login failures from one source IP (spray/brute force).",
             category="auth", action="login_failure", outcome="denied",
             group_by="source_addr", window_s=300, threshold=15,
             severity="serious", response="alert"),
        Rule(id="credential_guess",
             description="Several login failures then a success for one identity "
                         "(a likely successful guess).",
             category="auth", action="login_failure", outcome="denied",
             then_action="login_success", group_by="actor", window_s=600, threshold=5,
             severity="serious", response="alert"),
        Rule(id="bulk_exfiltration",
             description="A burst of reads by one actor (possible bulk exfiltration).",
             category="access", action="read", outcome="ok",
             group_by="actor", window_s=600, threshold=100,
             severity="warn", response="flag"),
        Rule(id="mass_delete",
             description="A burst of deletions by one actor (mass deletion).",
             category="mutate", action="soft_delete",
             group_by="actor", window_s=300, threshold=20,
             severity="warn", response="flag"),

        # --- share links (OUTSIDE_SHARE_LINKS §8.4) ------------------------
        # THRESHOLD 1, deliberately. share_service only emits this once it has
        # already adjudicated a link as under attack — counted the failures,
        # weighted the timing trips, and locked the link. Re-deriving that
        # judgement from a burst here would mean two systems having to agree on
        # what an attack looks like, and the one WITHOUT the per-link state
        # would be the weaker judge.
        Rule(id="share_link_brute_force",
             description="A share link was locked after repeated failed codes "
                         "(adjudicated brute force against a public link).",
             # Grouped by actor, which for a share event IS the link:
             # share_service emits these as `share:<link_uid>`, so per-actor
             # grouping is per-link without needing a new dimension.
             category="auth", action="share_link_locked", outcome="denied",
             group_by="actor", window_s=3600, threshold=1,
             severity="serious", response="alert"),

        # The broader signal, for what the lockout does NOT catch: denials
        # spread thinly across MANY links from one source. Each link stays under
        # its own threshold, so no lockout ever fires; the source is the only
        # dimension that sees it. Grouped by source_addr for exactly that reason.
        Rule(id="share_link_denial_burst",
             description="A burst of share-link denials from one source "
                         "(scanning for live links).",
             category="access", action="share_link_denied", outcome="denied",
             group_by="source_addr", window_s=600, threshold=30,
             severity="warn", response="flag"),
    ]
