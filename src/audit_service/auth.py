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

"""Bridge-token (HS256 JWT) verification + the AUDIT_READ gate (§8).

The http_bridge issues HS256 JWTs with claims ``{sub, tenant, roles:{tenant:[...]},
exp}``. A caller may read a tenant's audit log iff they administer THAT tenant (a
member of ``admin_role`` in that tenant's own roles), or hold a deployment read
role from admin_master_control's session — that is AUDIT_READ. ``system_admin``
from a tenant token confers nothing here (S1).
Verification is dependency-free (HMAC-SHA256) so the read API needs no PyJWT.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time
from dataclasses import dataclass


class AuthError(Exception):
    pass


@dataclass
class Identity:
    user: str
    roles_by_tenant: dict  # {tenant: [roles]}
    #: DEPLOYMENT-TIER roles, held in no tenant. These come from a token minted
    #: by admin_master_control, whose `roles` claim is a flat list because its
    #: authority is not per-tenant — that is the whole point of the tier.
    #:
    #: Kept OUT of roles_by_tenant deliberately. Putting them under a synthetic
    #: tenant key would make them show up in `roles_for(<that key>)` and in
    #: `all_roles()`, and `all_roles()` is what the system_admin check reads —
    #: so a deployment role would start satisfying a tenant-admin test by
    #: accident.
    deployment_roles: frozenset = frozenset()

    def roles_for(self, tenant: str) -> list:
        return self.roles_by_tenant.get(tenant, [])

    def all_roles(self) -> set:
        out: set = set()
        for rs in self.roles_by_tenant.values():
            out.update(rs)
        return out


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


#: How admin_master_control records a second factor in `amr` (its
#: auth.SECOND_FACTORS). A console session without one is a password-only login
#: the console itself would refuse at this tier.
DEPLOYMENT_SECOND_FACTORS = frozenset({"totp", "webauthn", "recovery", "email", "oauth"})
DEPLOYMENT_ISSUER = "admin-master-control"


def verify_jwt(token: str, secret: str, *, leeway: int = 30,
               deployment_audience: str = "", deployment_secret: str = "",
               deployment_require_mfa: bool = True) -> Identity:
    """Verify a token and resolve who it is.

    TWO TOKEN SHAPES, and the second is admitted only on its audience:

      * a tenant door's token: `roles` is `{tenant: [roles]}`. Unchanged.
      * admin_master_control's: `roles` is a flat LIST, because deployment
        authority is not per-tenant. Accepted as deployment roles ONLY when
        `aud` equals ``deployment_audience``; without that the list is ignored
        and the caller gets nothing.

    NOTE, because it surprised me: this function does not otherwise check `aud`
    at all, and the bridge does not set one. So any token signed with the shared
    secret verifies here regardless of who minted it for whom. That is
    pre-existing and is NOT changed here — requiring `aud` would reject every
    bridge token in existence — but it is why the deployment path is gated on a
    positive audience match rather than on the shape of the roles claim. Shape
    alone would let a bridge token with a list-shaped roles claim become a
    deployment identity.

    THE CONSOLE'S OWN SECRET (``deployment_secret``). admin_master_control signs
    its sessions with a secret of its own, deliberately not the platform's — so it
    cannot mint a tenant door's token. It forwards the signed-in administrator's
    session here, and a token that verifies under THAT secret is admitted only
    as a deployment identity, never a tenant one: audience, issuer and expiry
    must all be present and right, `roles` must be a list, and (by default) `amr`
    must show the second factor the console requires at its tier. Anything else
    signed with it is refused outright rather than falling through to the
    tenant-token path.
    """
    if not secret and not deployment_secret:
        raise AuthError("JWT verification is not configured (FILEENGINE_JWT_SECRET)")
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
    except ValueError:
        raise AuthError("malformed token")
    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
        sig = _b64url_decode(sig_b64)
    except Exception as e:
        raise AuthError("bad signature encoding") from e

    def _signed_by(key: str) -> bool:
        if not key:
            return False
        expected = hmac.new(key.encode(), signing_input, hashlib.sha256).digest()
        return hmac.compare_digest(sig, expected)

    try:
        header = json.loads(_b64url_decode(header_b64))
    except Exception as e:
        raise AuthError("bad header") from e
    # HMAC-SHA256 is all either issuer signs with; anything else is not ours,
    # whatever its signature happens to compare as.
    if header.get("alg") != "HS256":
        raise AuthError("unsupported token algorithm")

    if _signed_by(secret):
        by_console = False
    elif _signed_by(deployment_secret):
        by_console = True
    else:
        raise AuthError("bad signature")
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as e:
        raise AuthError("bad payload") from e
    if not isinstance(payload, dict):
        raise AuthError("bad payload")
    if by_console:
        return _console_identity(payload, leeway=leeway,
                                 deployment_audience=deployment_audience,
                                 require_mfa=deployment_require_mfa)
    exp = payload.get("exp")
    if exp is not None and time.time() > _exp_seconds(exp) + leeway:
        raise AuthError("token expired")
    raw = payload.get("roles")
    user = str(payload.get("sub") or payload.get("user") or "")

    if isinstance(raw, list):
        aud = payload.get("aud")
        if deployment_audience and aud == deployment_audience:
            return Identity(user=user, roles_by_tenant={},
                            deployment_roles=frozenset(str(r) for r in raw))
        # A list-shaped roles claim from anywhere else resolves to no authority
        # rather than to a guess.
        return Identity(user=user, roles_by_tenant={})

    roles = raw if isinstance(raw, dict) else {}
    if not all(isinstance(v, (list, tuple)) for v in roles.values()):
        # list(5) was a TypeError (HTTP 500); list("admins") silently became
        # characters. A malformed claim is a refusal (BUG-A8).
        raise AuthError("malformed roles claim")
    return Identity(user=user, roles_by_tenant={k: list(v) for k, v in roles.items()})


def _exp_seconds(exp) -> float:
    """``exp`` as finite epoch seconds, or AuthError.

    float() alone turned "nan" into a token that never expires (every
    comparison with NaN is False) and "abc"/[] into a 500 (BUG-A8)."""
    if isinstance(exp, bool):
        raise AuthError("malformed exp claim")
    try:
        value = float(exp)
    except (TypeError, ValueError, OverflowError):
        raise AuthError("malformed exp claim") from None
    if not math.isfinite(value):
        raise AuthError("malformed exp claim")
    return value


def _console_identity(payload: dict, *, leeway: int, deployment_audience: str,
                      require_mfa: bool) -> Identity:
    """A session minted by admin_master_control, or a refusal. Never a tenant identity."""
    if not deployment_audience or payload.get("aud") != deployment_audience:
        raise AuthError("console token for another audience")
    if payload.get("iss") != DEPLOYMENT_ISSUER:
        raise AuthError("console token from another issuer")
    exp = payload.get("exp")
    if exp is None:
        raise AuthError("console token without expiry")
    if time.time() > _exp_seconds(exp) + leeway:
        raise AuthError("token expired")
    raw = payload.get("roles")
    if not isinstance(raw, list):
        raise AuthError("console token without deployment roles")
    if require_mfa and not DEPLOYMENT_SECOND_FACTORS.intersection(payload.get("amr") or ()):
        raise AuthError("console session without a second factor")
    user = str(payload.get("sub") or "")
    if not user:
        raise AuthError("console token without a subject")
    return Identity(user=user, roles_by_tenant={},
                    deployment_roles=frozenset(str(r) for r in raw))


# --- reserved role names ------------------------------------------------------
#
# Names a TENANT's directory may never confer. A tenant administrator can create
# and join groups in their own tenant, so a group called `system_admin` there
# would otherwise make them break-glass (PLAN_security_and_function_gaps.md S1,
# verified on dev 2026-11-29: it read every other tenant's audit log here).
#
# The same rule as ldap_manager's tenant_access.is_reserved_role_name and the
# bridge's tenant_roles::isReservedDirectoryRole: the `system_` prefix, plus
# the names only the doors derive (`tenant_admin`, `erasure_admin`) or only the
# audit service asserts (`accountability_reader`). Compared as LDAP compares a
# cn (caseIgnoreMatch): trimmed, inner whitespace collapsed, case-folded.
RESERVED_ROLE_PREFIX = "system_"
CORE_ONLY_ROLES = frozenset({"tenant_admin", "erasure_admin", "accountability_reader"})


def normalise_role_name(name) -> str:
    """A role name as LDAP would compare it."""
    return " ".join(str(name or "").split()).casefold()


def is_reserved_role_name(name) -> bool:
    """Whether ``name`` is one a tenant's directory may never confer."""
    n = normalise_role_name(name)
    return bool(n) and (n.startswith(RESERVED_ROLE_PREFIX) or n in CORE_ONLY_ROLES)


def strip_reserved_roles(roles) -> list:
    """``roles`` without the reserved names, order kept."""
    return [r for r in (roles or []) if not is_reserved_role_name(r)]


def has_audit_read(identity: Identity, tenant: str | None, *,
                   admin_role: str, system_admin_role: str = "system_admin",
                   deployment_read_roles: tuple = ()) -> bool:
    """AUDIT_READ: a deployment reader (any tenant, or global), or admin of `tenant`.

    TWO ROADS, and only two:

      * the deployment tier — ``deployment_read_roles`` held as DEPLOYMENT roles,
        which only admin_master_control's forwarded session carries (see
        verify_jwt). It reads every tenant and the global log (``tenant=None``).
      * a tenant token — the caller holds ``admin_role`` IN ``tenant`` itself:
        ``roles_for(tenant)``, never the union of every tenant it belongs to.

    ``system_admin`` from a tenant token is NOT honoured, for any tenant or for
    none (PLAN_security_and_function_gaps.md S1). Tenant roles are LDAP group
    names under the tenant's own OU, which that tenant's administrator can
    create; reserved names are stripped before anything is compared, so a
    forged `system_admin`, `tenant_admin` or `system_security` group confers
    nothing here. ``system_admin_role`` is kept in the signature only so
    existing callers and configuration keep working; it grants nothing.

    `system_admin` is the core's ACL bypass. A deployment security role needs to
    read the audit ledger and nothing else, which is why the deployment tier has
    its own roles rather than a system_admin token.

    A blank or whitespace-only ``tenant`` is treated as no tenant (cross-tenant),
    never as a tenant called "".
    """
    del system_admin_role  # deliberately not honoured (S1)
    if deployment_read_roles and identity.deployment_roles.intersection(deployment_read_roles):
        return True     # the deployment tier reads every tenant, and global
    if tenant is None or not str(tenant).strip():
        return False    # a tenant token may not read the global log
    if is_reserved_role_name(admin_role):
        return False    # a misconfiguration that would trust a forgeable name
    return admin_role in strip_reserved_roles(identity.roles_for(tenant))
