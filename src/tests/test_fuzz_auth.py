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

"""Fuzz the AUDIT_READ door: token verification and the tenant gate.

Properties:
* An UNSIGNED or wrongly-signed input — random bytes, truncated / extra
  segments, NUL, surrogates, 100k chars, alg confusion — is always ``AuthError``
  and never an identity (the forgeable surface; must never 500).
* ``has_audit_read`` grants only (a) a deployment reader role carried as a
  deployment role, or (b) the exact admin role, unreserved, IN the asked tenant.
  Homoglyphs, case/whitespace variants, other tenants' grants, blank tenants and
  reserved names never grant.

Signed tokens with malformed claims are pinned separately (BUG-A8).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from audit_service.auth import AuthError, Identity, has_audit_read, verify_jwt

from . import fuzz_util as fz

SECRET = "fuzz-secret"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _sign(header: dict, payload: dict, key: str = SECRET) -> str:
    h, p = _b64(json.dumps(header).encode()), _b64(json.dumps(payload).encode())
    sig = hmac.new(key.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64(sig)}"


def _forged(r) -> str:
    good = _sign({"alg": "HS256"}, {"sub": "eve", "roles": {"acme": ["administrators"]}})
    h, p, s = good.split(".")
    k = r.randrange(9)
    if k == 0:
        return _sign({"alg": "HS256"}, {"sub": "eve", "roles": {"acme": ["administrators"]}},
                     key=r.choice(["", "wrong", SECRET + "x", SECRET[:-1]]) or "k")
    if k == 1:
        return _sign({"alg": r.choice(["none", "HS512", "RS256", "hs256", "", None])},
                     {"sub": "eve"})[:-3] + "AAA"
    if k == 2:
        return f"{h}.{_b64(json.dumps({'sub': 'eve', 'roles': {'x': ['administrators']}}).encode())}.{s}"
    if k == 3:
        return ".".join([h, p, s, r.choice(["", "x"])])
    if k == 4:
        return r.choice(["", ".", "..", "...", h, f"{h}.{p}"])
    if k == 5:
        return fz.long_string(r)
    if k == 6:
        return r.choice(fz.NASTY_STRINGS) + "." + fz.text(r) + "." + fz.text(r)
    if k == 7:   # flip one char of the signature
        i = r.randrange(len(s))
        return f"{h}.{p}.{s[:i]}{'A' if s[i] != 'A' else 'B'}{s[i + 1:]}"
    return f"{_b64(bytes(r.getrandbits(8) for _ in range(r.randint(0, 40))))}.{p}.{s}"


def test_fuzz_unsigned_or_forged_tokens_are_auth_errors():
    salt = "jwt-forged"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        # The API reads the bearer from an HTTP header, which Starlette decodes
        # as latin-1: re-express the input as the str a header could carry
        # (a lone surrogate cannot arrive that way).
        tok = _forged(r).encode("utf-8", "surrogatepass").decode("latin-1")
        msg = fz.where(salt, i, tok)
        try:
            ident = verify_jwt(tok, SECRET)
        except AuthError:
            continue
        except Exception as e:  # noqa: BLE001
            raise AssertionError(f"{type(e).__name__}: {e} {msg}") from e
        raise AssertionError(f"forged token verified as {ident!r} {msg}")


def test_fuzz_well_formed_signed_tokens_resolve_their_own_roles_only():
    salt = "jwt-signed"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        roles = {fz.text(r, 6) or "t": [r.choice(["administrators", "users", "x"])]
                 for _ in range(r.randint(0, 3))}
        payload = {"sub": fz.text(r, 10), "roles": roles}
        if r.random() < 0.5:
            payload["exp"] = r.choice([4_102_444_800, 4_102_444_800.5])
        msg = fz.where(salt, i, payload)
        ident = verify_jwt(_sign({"alg": "HS256"}, payload), SECRET)
        assert ident.roles_by_tenant == roles, msg
        assert ident.deployment_roles == frozenset(), msg
        # A list-shaped roles claim without the deployment audience is nothing.
        listy = verify_jwt(_sign({"alg": "HS256"}, {**payload, "roles": ["audit_reader"]}),
                           SECRET, deployment_audience="console")
        assert listy.roles_by_tenant == {} and listy.deployment_roles == frozenset(), msg


ADMIN = "administrators"
VARIANTS = ["Administrators", " administrators", "administrators ", "аdministrators",
            "administrator", "administrators\x00", "ａｄｍｉｎｉｓｔｒａｔｏｒｓ", "admin",
            "system_admin", "tenant_admin", "system_security"]


def test_fuzz_has_audit_read_grants_only_the_exact_role_in_the_exact_tenant():
    salt = "audit-read"
    r = fz.rng(salt)
    tenants = ["acme", "beta", "", " ", "\x00", "../acme", "ACME", "acme ", None]
    for i in range(fz.iterations()):
        by_tenant = {}
        for t in r.sample(["acme", "beta", "gamma", "ACME", ""], r.randint(0, 4)):
            by_tenant[t] = r.sample([ADMIN, "users"] + VARIANTS, r.randint(0, 3))
        dep = frozenset(r.sample(["audit_reader", "deployment_owner", "Audit_Reader", ""],
                                 r.randint(0, 2)))
        ident = Identity(user="u", roles_by_tenant=by_tenant, deployment_roles=dep)
        tenant = r.choice(tenants)
        readers = r.choice([(), ("audit_reader",), ("audit_reader", "deployment_owner")])
        msg = fz.where(salt, i, (by_tenant, dep, tenant, readers))
        got = has_audit_read(ident, tenant, admin_role=ADMIN, deployment_read_roles=readers)
        if dep & set(readers):
            want = True
        elif tenant is None or not str(tenant).strip():
            want = False
        else:
            want = ADMIN in by_tenant.get(tenant, [])
        assert got is want, msg


def test_a_reserved_admin_role_setting_never_grants():
    for role in ["system_admin", "tenant_admin", "System_Admin", " system_admin "]:
        ident = Identity(user="u", roles_by_tenant={"acme": [role]})
        assert has_audit_read(ident, "acme", admin_role=role) is False, role
