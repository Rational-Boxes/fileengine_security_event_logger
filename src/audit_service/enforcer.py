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

"""The auto_disable enforcer (PLAN_security_and_function_gaps.md, Phase 2 S5 §3).

``LdapManagerEnforcer`` calls ldap_manager's ``POST /internal/users/suspend``,
which removes the person from the tenant, purges their tenant credentials and
writes the revocation epoch every door checks. The result is mapped to the
incident's ``action_taken``:

=====================  ==================================================
``disabled``           200 ``suspended: true`` (``removed_roles`` recorded), or
                       200 ``suspended: false, reason: not_a_member`` — the
                       person already has no standing in the tenant
``disable_refused``    409; the refusal ``code`` is recorded
``disable_failed``     anything else: another status, a body that does not
                       say ``suspended``, a timeout, a refused connection
``disable_unavailable``  no enforcer configured (the default :class:`Enforcer`)
=====================  ==================================================

``would_disable`` (dry run) is decided by the engine, which then calls nothing.

Standard library only (urllib): the ``audit-rules`` image installs no HTTP
client, and one POST does not justify adding one.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass, field

log = logging.getLogger("audit_service.enforcer")

SUSPEND_PATH = "/internal/users/suspend"

DISABLED = "disabled"
REFUSED = "disable_refused"
FAILED = "disable_failed"
UNAVAILABLE = "disable_unavailable"
WOULD_DISABLE = "would_disable"
#: Stored while the enforcer runs; replaced by the outcome. An incident left in
#: this state means the update after the call failed — the call itself may have
#: succeeded, so it is not reported as either.
PENDING = "disable_pending"


@dataclass(frozen=True)
class EnforcementResult:
    action_taken: str
    detail: dict = field(default_factory=dict)


class Enforcer:
    """The default when nothing is configured. It removes nobody AND SAYS SO:
    the incident reads ``disable_unavailable``, never ``disabled``."""

    configured = False

    def suspend(self, *, tenant, subject, reason, incident_id) -> EnforcementResult:
        log.error("auto_disable NOT ENFORCED (no enforcer configured): %s in %s",
                  subject, tenant)
        return EnforcementResult(UNAVAILABLE, {})


def _urllib_transport(url: str, body: bytes, headers: dict, timeout: float):
    """POST and return ``(status, body_bytes)``. An HTTP error status is a
    result, not an exception; a network failure or timeout raises."""
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — configured URL
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        try:
            data = e.read()
        except Exception:  # noqa: BLE001
            data = b""
        return e.code, data


def _json(data: bytes):
    try:
        return json.loads(data or b"null")
    except (ValueError, TypeError):
        return None


class LdapManagerEnforcer(Enforcer):
    configured = True

    def __init__(self, url: str, secret: str, timeout: float = 5, *, transport=None):
        self.url = url.rstrip("/")
        self.secret = secret
        self.timeout = timeout
        self._transport = transport or _urllib_transport

    def __repr__(self) -> str:   # never the secret
        return f"LdapManagerEnforcer(url={self.url!r}, timeout={self.timeout!r})"

    def suspend(self, *, tenant, subject, reason, incident_id) -> EnforcementResult:
        if not tenant or not subject:
            return EnforcementResult(FAILED, {"error": "no tenant or subject to suspend"})
        body = json.dumps({"uid": subject, "tenant": tenant, "reason": reason,
                           "incident_id": incident_id}).encode()
        headers = {"Content-Type": "application/json", "X-Internal-Auth": self.secret}
        try:
            status, data = self._transport(self.url + SUSPEND_PATH, body, headers, self.timeout)
        except Exception as e:  # noqa: BLE001 — timeout, refused, DNS: all "failed"
            log.error("auto_disable call failed for %s in %s: %s", subject, tenant, e)
            return EnforcementResult(FAILED, {"error": str(e) or type(e).__name__})

        payload = _json(data)
        if status == 409:
            code = "unknown"
            if isinstance(payload, dict) and isinstance(payload.get("detail"), dict):
                code = str(payload["detail"].get("code") or "unknown")
            log.warning("auto_disable refused for %s in %s: %s", subject, tenant, code)
            return EnforcementResult(REFUSED, {"refusal": code})
        if status != 200:
            log.error("auto_disable for %s in %s: ldap_manager answered %s",
                      subject, tenant, status)
            return EnforcementResult(FAILED, {"error": f"http {status}"})
        if not isinstance(payload, dict) or not isinstance(payload.get("suspended"), bool):
            log.error("auto_disable for %s in %s: unrecognised 200 body", subject, tenant)
            return EnforcementResult(FAILED, {"error": "unrecognised response"})
        if payload["suspended"]:
            detail = {"removed_roles": list(payload.get("removed_roles") or [])}
            if payload.get("uid"):
                detail["uid"] = payload["uid"]
            return EnforcementResult(DISABLED, detail)
        if payload.get("reason") == "not_a_member":
            return EnforcementResult(DISABLED, {"suspended": False, "reason": "not_a_member",
                                                "removed_roles": []})
        return EnforcementResult(FAILED, {"error": f"not suspended: {payload.get('reason')}"})


def is_configured(config) -> bool:
    """Both AUDIT_ENFORCER_URL and AUDIT_ENFORCER_SECRET are set (non-blank).

    The ONE predicate for "auto_disable is enforced": ``audit-rules`` uses it
    to wire the enforcer and ``audit-api`` to report
    ``capabilities.auto_disable``. They run in different containers, so the
    deployment sets the same two variables on both.
    """
    return bool((getattr(config, "enforcer_url", "") or "").strip()
                and (getattr(config, "enforcer_secret", "") or "").strip())


def from_config(config) -> Enforcer:
    if not is_configured(config):
        return Enforcer()
    return LdapManagerEnforcer(config.enforcer_url.strip(), config.enforcer_secret.strip(),
                               timeout=getattr(config, "enforcer_timeout_s", 5))
