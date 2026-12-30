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

"""Fuzz the envelope contract (AUDIT_CONTRACT.md) and the core-record mapping.

The property is the consumer's: a message either becomes a row that the
production audit_log can hold (every bounded column within its width, codes in
range, a canonical UUID, an aware ts, detail that round-trips through the hash
canonicaliser) or is refused as ``InvalidEnvelope`` — the only exception the
consumer's poison path catches. Anything else aborts the whole read batch.

The classes the hardening pass found mishandled (BUG-A1..A4: unhashable codes,
out-of-range numeric ts, NaN in detail, NUL / lone surrogates) are fixed on
fix/hardening-findings, so they are no longer tolerated here: any of them now
fails the fuzz. Bounded by FUZZ_ITERATIONS, seeded by FUZZ_SEED.
"""
from __future__ import annotations

import json
import math
import uuid

from audit_service import codes
from audit_service.envelope import AuditRow, InvalidEnvelope, parse_envelope
from audit_service.hashing import canonical_json, canonical_row

from . import fuzz_util as fz

# Column widths of the production audit_log (conftest.AUDIT_LOG_DDL, mirroring
# the core's create_tenant_schema).
WIDTHS = {"action": 32, "actor": 255, "target_uid": 64, "source_iface": 16,
          "source_addr": 64, "request_id": 64}

GOOD = {
    "event_id": "11111111-1111-1111-1111-111111111111",
    "ts": "2026-07-10T12:00:00Z",
    "tenant": "acme",
    "category": "access",
    "action": "read",
    "outcome": "ok",
    "actor": "alice",
}
FIELDS = list(GOOD) + ["scope", "actor_roles", "target_uid", "target_name", "target_type",
                       "detail", "source_iface", "source_addr", "request_id"]


def _strict_json(s: str):
    def _no_const(c):
        raise ValueError(f"non-standard JSON constant {c}")
    return json.loads(s, parse_constant=_no_const)


def _check_row(row: AuditRow, env: dict, msg: str) -> list[str]:
    """Assert the row is insertable; return the names of pinned bugs it shows."""
    assert isinstance(row, AuditRow), msg
    for col, width in WIDTHS.items():
        v = getattr(row, col)
        assert v is None or (isinstance(v, str) and len(v) <= width), f"{col} {len(v)}>{width} {msg}"
    assert row.target_name is None, msg                     # names never stored
    assert row.category in codes.CATEGORY.values(), msg
    assert row.outcome in codes.OUTCOME.values(), msg
    assert row.target_type is None or row.target_type in codes.TARGET_TYPE.values(), msg
    assert str(uuid.UUID(row.event_id)) == row.event_id, msg
    assert row.ts.tzinfo is not None, msg
    assert row.scope in ("tenant", "global"), msg
    if row.scope == "tenant":
        assert row.tenant, msg
    # Required fields are never blank after parsing.
    assert row.action and row.actor, msg
    seen = []
    if row.detail is not None:
        # The verifier re-canonicalises detail read back from JSONB; the text
        # stored must reproduce itself or every such row reads as tampered.
        assert canonical_json(json.loads(row.detail)) == row.detail, msg
        try:
            _strict_json(row.detail)
        except ValueError:
            seen.append("BUG-A3 NaN/Infinity in detail")
    texts = [row.action, row.actor, row.actor_roles, row.target_uid, row.detail,
             row.source_iface, row.source_addr, row.request_id, row.tenant]
    if any(t is not None and "\x00" in t for t in texts):
        seen.append("BUG-A4 NUL byte in a text column")
    for t in texts:
        if t is not None:
            try:
                t.encode("utf-8")
            except UnicodeEncodeError:
                seen.append("BUG-A4 lone surrogate in a text column")
    if row.detail is not None and ("\\u0000" in row.detail or any(
            "\ud800" <= ch <= "\udfff" for ch in json.dumps(json.loads(row.detail),
                                                         ensure_ascii=False))):
        seen.append("BUG-A4 NUL / lone surrogate in detail (JSONB rejects both)")
    # The hash input must always be computable.
    canonical_row(event_id=row.event_id, ts=row.ts, category=row.category, action=row.action,
                  outcome=row.outcome, actor=row.actor, actor_roles=row.actor_roles,
                  target_uid=row.target_uid, target_name=row.target_name,
                  target_type=row.target_type, detail=row.detail,
                  source_iface=row.source_iface, source_addr=row.source_addr,
                  request_id=row.request_id, tenant=None)
    return seen


def _mutated_envelope(r):
    env = dict(GOOD)
    if r.random() < 0.3:
        env["event_id"] = str(uuid.UUID(int=r.getrandbits(128)))
    for _ in range(r.randint(1, 4)):
        key = r.choice(FIELDS)
        roll = r.random()
        if roll < 0.15:
            env.pop(key, None)
        elif roll < 0.6:
            env[key] = fz.nasty_value(r)
        elif key == "category":
            env[key] = r.choice(list(codes.CATEGORY))
        elif key == "outcome":
            env[key] = r.choice(list(codes.OUTCOME))
        elif key == "target_type":
            env[key] = r.choice(list(codes.TARGET_TYPE) + ["", None, "folder"])
        elif key == "scope":
            env[key] = r.choice(["tenant", "global", "Tenant", "", None])
        elif key == "ts":
            env[key] = r.choice(["2026-02-30T00:00:00Z", "2026-07-10T12:00:00+14:00",
                                 "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z",
                                 1_780_000_000, 1_780_000_000.5, "1780000000",
                                 "2026-07-10 12:00:00", "Z"])
        elif key == "detail":
            env[key] = r.choice([{"a": [1, 2, {"b": None}]}, '{"x": 1}', "not json",
                                 fz.deep(r), [], {}, "", '"quoted"'])
        elif key == "actor_roles":
            env[key] = r.choice([["a", "b"], [], "users", [1, None], ("x",)])
        else:
            env[key] = fz.text(r, 120)
    return env


def test_fuzz_parse_envelope_rows_fit_the_table_or_are_refused():
    salt = "envelope"
    r = fz.rng(salt)
    outcomes = {"row": 0, "refused": 0}
    for i in range(fz.iterations()):
        env = _mutated_envelope(r) if r.random() < 0.9 else fz.wrong_type(r)
        # Envelopes arrive as JSON off the Redis stream: only JSON-representable
        # values can reach parse_envelope (Python's encoder does emit NaN/Infinity).
        try:
            env = json.loads(json.dumps(env))
        except (TypeError, ValueError):
            continue
        msg = fz.where(salt, i, env)
        try:
            row = parse_envelope(env)
        except InvalidEnvelope:
            outcomes["refused"] += 1
            continue
        except Exception as e:  # noqa: BLE001 — anything else aborts a batch
            raise AssertionError(f"{type(e).__name__}: {e} escaped parse_envelope {msg}")
        outcomes["row"] += 1
        bugs = _check_row(row, env, msg)
        assert not bugs, f"{bugs} {msg}"
    # Both branches must have been exercised, or the fuzz measured nothing.
    if fz.iterations() >= 50:
        assert outcomes["row"] > 0 and outcomes["refused"] > 0, outcomes


def test_fuzz_oversized_fields_are_truncated_to_the_column_width():
    salt = "envelope-widths"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        env = dict(GOOD)
        for col in WIDTHS:
            env[col] = "x" * r.choice([0, 1, WIDTHS[col] - 1, WIDTHS[col], WIDTHS[col] + 1,
                                       10 * WIDTHS[col], 100_000])
        msg = fz.where(salt, i, {k: len(v) for k, v in env.items() if k in WIDTHS})
        if not env["action"] or not env["actor"]:
            try:
                parse_envelope(env)
            except InvalidEnvelope:
                continue
            raise AssertionError(f"blank required field accepted {msg}")
        row = parse_envelope(env)
        for col, width in WIDTHS.items():
            got = getattr(row, col)
            sent = env[col]
            if sent == "":
                assert got is None, msg
            else:
                assert got == sent[:width], f"{col} {msg}"


def test_fuzz_numeric_and_iso_ts_round_trip():
    salt = "envelope-ts"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        secs = r.randint(0, 4_102_444_800)   # 1970 .. 2100, all representable
        micros = r.randint(0, 999_999)
        env = dict(GOOD, ts=secs + micros / 1e6 if r.random() < 0.5 else secs)
        msg = fz.where(salt, i, env["ts"])
        row = parse_envelope(env)
        assert math.isclose(row.ts.timestamp(), env["ts"], abs_tol=1e-5), msg
        iso = row.ts.isoformat()
        assert parse_envelope(dict(GOOD, ts=iso)).ts == row.ts, msg


def test_fuzz_core_record_mapping_never_carries_a_name_and_keeps_tenancy():
    """``puller._to_audit_row``: every mapped row is scoped right and holds no
    name, and every bounded column fits its width (BUG-A5, fixed)."""
    from audit_service.puller import _to_audit_row
    from .test_accountability import make_record
    salt = "core-record"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        glob = r.choice(["", "acme", "x" * 300])
        rec = make_record(seq=r.randint(1, 2 ** 62), actor=fz.text(r, 300) or "a",
                          action=r.choice(["acl.grant", "x" * 100, "tenant.delete"]),
                          category=r.choice(["authorization", "identity", "destruction",
                                             "lifecycle", "unknown", ""]),
                          target_type=r.choice(["acl", "file", "tenant", "bogus", ""]),
                          global_tenant=glob,
                          source_iface=r.choice(["grpc", "", "cli:e2e_1790112576", "i" * 300]),
                          source_addr=r.choice(["10.0.0.7", "", "a" * 65, "a" * 1000]),
                          target_uid=r.choice(["f4c1a2", "", "u" * 64, "u" * 65]))
        tenant = None if r.random() < 0.3 else r.choice(["acme", "beta"])
        msg = fz.where(salt, i, (tenant, glob, rec.category))
        row = _to_audit_row(rec, tenant)
        assert row.target_name is None, msg
        assert len(row.action) <= 32 and len(row.actor) <= 255, msg
        for col, width in (("source_iface", 16), ("source_addr", 64), ("target_uid", 64)):
            v = getattr(row, col)
            assert v is None or len(v) <= width, f"{col} {msg}"
        assert row.category in codes.CATEGORY.values(), msg
        if tenant is None:
            assert row.scope == "global" and row.tenant == (glob or None), msg
        else:
            assert row.scope == "tenant" and row.tenant == tenant, msg
        d = json.loads(row.detail)
        assert d["accountability_seq"] == rec.seq, msg
