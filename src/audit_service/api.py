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

"""Audit query/export/verify HTTP API (§9), gated by AUDIT_READ (§8).

The audit_service owns the audit data + the hash chain, so it also serves the
read side. Every read is itself audited (audit_read / audit_export — "audit the
auditors", §8). No MCP surface (§13). The Phase-9 console (in ldap_manager)
consumes these endpoints.
"""
from __future__ import annotations

import logging
import math
import re

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse

import dataclasses

from . import auth, db, enforcer as enforcer_mod, queries, security
from . import drain_health
from .feed_audit import FeedAuditor
from .config import Config, load_dotenv
from .engine import RulesEngine
from . import queue as ack_queue
from .publisher import AuditPublisher
from .rules import Rule
from .verify import verify_chain
from .naming import valid_tenant_name


class _Noop:
    """No-op store/notifier/enforcer for validate-against-history replays.

    The replay's enforcer removes nobody: a validation that reached a real
    enforcer would suspend people for history."""
    def record(self, *_a): ...
    def alert(self, *_a): ...
    def notify_admins_mandatory(self, *_a): ...

    def suspend(self, **_k):
        return enforcer_mod.EnforcementResult(enforcer_mod.UNAVAILABLE, {})

log = logging.getLogger("audit_service.api")

_VERSION = "0.1.0"


def _check_drain(config) -> tuple:
    """Readiness view of the accountability drain. Blocking (psycopg)."""
    conn = None
    try:
        conn = db.connect(config)
        state = drain_health.snapshot(conn)
        ok, reason = drain_health.is_healthy(state)
        return ok, {"ok": ok, "reason": reason,
                    "halted": state["halted"],
                    "oldest_pass_age_s": state["oldest_pass_age_s"]}
    except Exception as e:  # noqa: BLE001 — readiness must never raise
        log.warning("readyz drain check failed: %s", e)
        # Unknown is not unhealthy: failing readiness because the probe itself
        # could not run would take the service down for a monitoring fault.
        return True, {"ok": True, "reason": f"unavailable ({e})"}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _check_db(config) -> bool:
    """Readiness probe: the audit query API serves from Postgres, so it is ready
    iff a connection + trivial query succeeds. Blocking (psycopg) — run off the
    event loop."""
    try:
        conn = db.connect(config)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        finally:
            conn.close()
        return True
    except Exception as e:  # noqa: BLE001 — readiness must never raise
        log.warning("readyz db check failed: %s", e)
        return False


_ECHO_MAX = 200
_UNSTORABLE = re.compile("[\x00\ud800-\udfff]")


def _json_safe(v, depth: int = 0):
    """``v`` reduced to something a strict JSON encoder can always emit."""
    if v is None or isinstance(v, (bool, int)):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else repr(v)
    if isinstance(v, str):
        return _UNSTORABLE.sub("\ufffd", v[:_ECHO_MAX])
    if depth < 4 and isinstance(v, (list, tuple)):
        return [_json_safe(x, depth + 1) for x in list(v)[:20]]
    if depth < 4 and isinstance(v, dict):
        return {_UNSTORABLE.sub("\ufffd", str(k)[:_ECHO_MAX]): _json_safe(x, depth + 1)
                for k, x in list(v.items())[:20]}
    return _UNSTORABLE.sub("\ufffd", repr(v)[:_ECHO_MAX])


def _install_validation_handler(app) -> None:
    """FastAPI's default 422 echoes the offending input, so a NaN, a lone
    surrogate or a deep structure in a POST body turned the 422 into a 500 while
    being reported. Same ``{"detail": [...]}`` envelope, echo made JSON-safe."""
    from fastapi.exceptions import RequestValidationError
    from fastapi.responses import JSONResponse

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request, exc):  # noqa: ARG001
        errors = []
        for err in exc.errors():
            e = {k: v for k, v in dict(err).items() if k not in ("input", "ctx", "url")}
            if "input" in err:
                e["input"] = _json_safe(err["input"])
            if err.get("ctx"):
                e["ctx"] = _json_safe(err["ctx"])
            e["loc"] = _json_safe(list(err.get("loc", ())))
            if "msg" in e:
                e["msg"] = _json_safe(e["msg"])
            errors.append(e)
        return JSONResponse(status_code=422, content={"detail": errors})


def tenant_param(tenant: str | None = Query(default=None)) -> str | None:
    """The ``tenant`` query parameter under the tenant-name rule.

    Absent or blank keeps its existing meaning (no tenant: cross-tenant, which
    ``has_audit_read`` admits only for the deployment tier). Anything else must
    be a tenant name ([a-z0-9_]+, a case variant lower-cased) or the request is
    refused with 400 -- never passed through to a schema name."""
    if tenant is None or not tenant.strip():
        return tenant
    name = valid_tenant_name(tenant)
    if not name:
        raise HTTPException(status_code=400, detail="tenant is not a valid tenant name")
    return name


def create_app(config: Config | None = None) -> FastAPI:
    config = config or Config()
    app = FastAPI(title="FileEngine Audit Query API", version="0.1.0")
    app.state.config = config
    _install_validation_handler(app)

    # Route-scoped IP allowlist for the unauthenticated monitoring endpoints
    # (security review L2). Endpoints already bind loopback; when
    # FILEENGINE_MONITORING_ALLOW_IPS is set (comma-separated client IPs), a
    # monitoring request from a non-listed address is refused with 403.
    import os as _os
    from fastapi.responses import JSONResponse as _JSONResponse
    _monitor_allow = {ip.strip() for ip in
                      _os.environ.get("FILEENGINE_MONITORING_ALLOW_IPS", "").split(",") if ip.strip()}

    @app.middleware("http")
    async def _guard_monitoring(request, call_next):
        if _monitor_allow and request.url.path in {"/healthz", "/readyz", "/poolz", "/metrics"}:
            client = request.client.host if request.client else ""
            if client not in _monitor_allow:
                return _JSONResponse({"error": "forbidden"}, status_code=403)
        return await call_next(request)
    app.state.publisher = None

    # ------------------------------- health --------------------------------
    # Same telemetry surface as the sibling services so the cloud monitor can
    # scrape every component uniformly. /healthz = liveness; /readyz gates on the
    # Postgres backing store the query API serves from.
    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "service": "audit-api", "version": _VERSION}

    @app.get("/readyz")
    async def readyz() -> JSONResponse:
        checks = {"db": await run_in_threadpool(_check_db, config)}
        # The accountability drain is part of what this service promises, not a
        # side job: while a chain is halted on an integrity break, or the drain
        # has stopped advancing, the security log is knowingly incomplete. Both
        # conditions are otherwise invisible — they throw nothing and look
        # exactly like a quiet period.
        drain_ok, drain_detail = await run_in_threadpool(_check_drain, config)
        checks["accountability_drain"] = drain_ok
        ready = all(checks.values())
        return JSONResponse(status_code=200 if ready else 503,
                            content={"ready": ready, "checks": checks,
                                     "accountability_drain": drain_detail})

    @app.get("/drainz")
    def drainz() -> JSONResponse:
        """The drain's state in full: per-chain cursors, ages, and any halt.

        Separate from /readyz because an operator answering "why is this not
        ready?" needs the reason and the seq to look at, and a boolean cannot
        carry either.
        """
        conn = None
        try:
            conn = db.connect(config)
            return JSONResponse(content=drain_health.snapshot(conn))
        except Exception as e:  # noqa: BLE001
            return JSONResponse(status_code=503, content={"error": str(e)})
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def identity(authorization: str | None = Header(default=None)) -> auth.Identity:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        try:
            return auth.verify_jwt(authorization.split(" ", 1)[1].strip(), config.jwt_secret,
                                   deployment_audience=config.deployment_audience,
                                   deployment_secret=config.deployment_jwt_secret,
                                   deployment_require_mfa=config.deployment_require_mfa)
        except auth.AuthError as e:
            raise HTTPException(status_code=401, detail=str(e))

    def require_read(tenant: str | None, ident: auth.Identity) -> None:
        if not auth.has_audit_read(ident, tenant, admin_role=config.admin_role,
                                   system_admin_role=config.system_admin_role,
                                   deployment_read_roles=config.deployment_read_roles):
            raise HTTPException(status_code=403, detail="AUDIT_READ required")

    def _publish_read(actor: str, tenant: str | None, action: str, detail: dict) -> None:
        try:
            if app.state.publisher is None:
                app.state.publisher = AuditPublisher.from_env()
            app.state.publisher.publish(
                category="admin", action=action, outcome="ok", actor=actor or "unknown",
                scope=("global" if tenant is None else "tenant"), tenant=tenant,
                source_iface="rest", detail=detail)
        except Exception:
            log.warning("failed to audit an audit read", exc_info=True)

    def audit_the_auditors(action: str, ident: auth.Identity, tenant: str | None, detail: dict) -> None:
        _publish_read(ident.user, tenant, action, detail)

    # S9: live-feed polls collapse into one audit_read per (user, tenant) per
    # 10 minutes — see feed_audit. Pending counts are written on shutdown.
    app.state.feed_auditor = FeedAuditor(_publish_read, window_s=config.feed_audit_window_s,
                                         sweep_interval_s=60)
    app.router.on_shutdown.append(lambda: app.state.feed_auditor.flush_all())

    def _filters(actor, target_uid, category, action, outcome, from_ts, to_ts,
                 source_addr=None) -> dict:
        """The query/export filters, validated before any database work (S8).

        ``from``/``to`` are ISO 8601; a value with no zone is UTC. An
        unparseable bound, category or outcome is a 400 here, not a 500 from
        Postgres (or, for export, a stream that dies after its 200).
        """
        try:
            lo = queries.parse_time_bound(from_ts, "from")
            hi = queries.parse_time_bound(to_ts, "to")
            filters = {"actor": actor, "target_uid": target_uid, "category": category,
                       "action": action, "outcome": outcome, "from_ts": lo, "to_ts": hi,
                       "source_addr": (source_addr or "").strip() or None}
            queries._build_where(filters)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        return filters

    def _detail(filters: dict) -> dict:
        """The filters as recorded in the audit_read row (JSON-safe)."""
        return {k: (v.isoformat() if hasattr(v, "isoformat") else v)
                for k, v in filters.items() if v}

    @app.get("/v1/audit/query")
    def query_audit(tenant: str | None = Depends(tenant_param), actor: str | None = None,
                    source_addr: str | None = None,
                    target_uid: str | None = None, category: str | None = None,
                    action: str | None = None, outcome: str | None = None,
                    from_ts: str | None = Query(default=None, alias="from"),
                    to_ts: str | None = Query(default=None, alias="to"),
                    page: int = 0, page_size: int = 100,
                    feed: str | None = Query(default=None),
                    ident: auth.Identity = Depends(identity)):
        """One page of a tenant's audit log, newest first.

        ``feed=1`` (or ``true``/``yes``/``on``) marks a live-feed poll (S9):
        ``audit_read`` rows are left out of the result server-side, and the
        poll is audited through the FeedAuditor — the first per (user, tenant)
        as usual with ``feed: true`` in its detail, later ones within 10
        minutes collapsed into one ``audit_read`` with detail
        ``{kind: "live_feed", polls, since, until}``. Without ``feed``, every
        search is audited individually, as before.

        ``from`` / ``to`` (inclusive) are ISO 8601 date-times, e.g.
        ``2026-11-29T10:15:00Z`` or ``2026-11-29T11:15:00+01:00``. A value
        with NO zone is read as UTC — send the offset if you mean local time.
        Unparseable values are 400.
        """
        require_read(tenant, ident)
        page_size = max(1, min(page_size, config.query_max_page))
        filters = _filters(actor, target_uid, category, action, outcome, from_ts, to_ts,
                           source_addr)
        is_feed = str(feed or "").strip().lower() in ("1", "true", "yes", "on")
        if is_feed:
            filters["exclude_actions"] = ["audit_read"]
        conn = db.connect(config)
        try:
            rows = queries.query(conn, tenant, filters, page=page, page_size=page_size)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        finally:
            conn.close()
        if is_feed:
            detail = _detail({k: v for k, v in filters.items() if k != "exclude_actions"})
            app.state.feed_auditor.poll(ident.user or "unknown", tenant,
                                        {**detail, "page_size": page_size})
        else:
            audit_the_auditors("audit_read", ident, tenant, _detail(filters))
        return {"rows": rows, "page": page, "page_size": page_size, "count": len(rows)}

    @app.get("/v1/audit/export")
    def export_audit(tenant: str | None = Depends(tenant_param), actor: str | None = None,
                    source_addr: str | None = None,
                     target_uid: str | None = None, category: str | None = None,
                     action: str | None = None, outcome: str | None = None,
                     from_ts: str | None = Query(default=None, alias="from"),
                     to_ts: str | None = Query(default=None, alias="to"),
                     ident: auth.Identity = Depends(identity)):
        """NDJSON dump, oldest first. Same filters as /v1/audit/query: ``from`` /
        ``to`` are ISO 8601, a value with no zone is UTC, junk is 400."""
        require_read(tenant, ident)
        filters = _filters(actor, target_uid, category, action, outcome, from_ts, to_ts,
                           source_addr)

        def stream():
            conn = db.connect(config)
            try:
                yield from queries.export_ndjson(conn, tenant, filters)
            finally:
                conn.close()

        audit_the_auditors("audit_export", ident, tenant, _detail(filters))
        return StreamingResponse(stream(), media_type="application/x-ndjson")

    @app.get("/v1/audit/verify")
    def verify_audit(tenant: str | None = Depends(tenant_param),
                     ident: auth.Identity = Depends(identity)):
        require_read(tenant, ident)
        conn = db.connect(config)
        try:
            res = verify_chain(conn, tenant)
        finally:
            conn.close()
        return {"ok": res.ok, "checked": res.checked,
                "first_broken_seq": res.first_broken_seq, "reason": res.reason,
                "anchored_at_seq": res.anchored_at_seq}

    # ---- security: incidents (§11) ----
    @app.get("/v1/security/incidents")
    def get_incidents(tenant: str | None = Depends(tenant_param), status: str | None = None,
                      limit: int = 100,
                      audience: str | None = Query(default=None),
                      scope: str | None = Query(default=None),
                      min_severity: str | None = Query(default=None),
                      order: str = Query(default="ts"),
                      ident: auth.Identity = Depends(identity)):
        """Incidents, optionally across every tenant.

        `tenant` omitted means EVERY tenant, which require_read admits only for
        a deployment reader (admin_master_control's forwarded session). The extra filters exist for the
        deployment tier's aggregated view (§3.4): `audience=deployment` is its
        inbox, `scope=global` is the cross-tenant detections specifically, and
        `order=severity` matters because a page of 100 ordered by time alone can
        be entirely `info` while a `critical` sits on page two.
        """
        require_read(tenant, ident)
        if order not in ("ts", "severity"):
            raise HTTPException(status_code=400, detail="order must be ts or severity")
        conn = db.connect(config)
        try:
            security.ensure_tables(conn)
            rows = security.list_incidents(conn, tenant, status=status,
                                           limit=max(1, min(limit, 500)),
                                           audience=audience, scope=scope,
                                           min_severity=min_severity, order=order)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        finally:
            conn.close()
        return {"incidents": rows}

    @app.post("/v1/security/incidents/{incident_id}/status")
    def set_incident(incident_id: int, body: dict, tenant: str | None = Depends(tenant_param),
                     ident: auth.Identity = Depends(identity)):
        """The original flat status setter. Kept for tenant-audience incidents.

        It writes a status onto the incident row, which cannot answer "who
        acknowledged this, and when" and cannot tell a decline from nobody
        looking. For DEPLOYMENT-audience items that is not good enough — §4 wants
        a procedure — so those go through /queue/transition below, and this
        refuses them rather than quietly offering a weaker path to the same rows.
        """
        require_read(tenant, ident)
        new_status = str(body.get("status", "acknowledged"))
        conn = db.connect(config)
        try:
            security.ensure_tables(conn)
            with conn.cursor() as cur:
                cur.execute("SELECT audience FROM public.security_incidents WHERE id = %s",
                            (incident_id,))
                row = cur.fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="incident not found")
            if row[0] == "deployment":
                raise HTTPException(
                    status_code=409,
                    detail="deployment-audience incidents use /v1/security/queue/transition, "
                           "which records who, when and why")
            ok = security.set_incident_status(conn, incident_id, new_status)
        finally:
            conn.close()
        if not ok:
            raise HTTPException(status_code=404, detail="incident not found")
        audit_the_auditors("incident_status", ident, tenant, {"id": incident_id, "status": new_status})
        return {"ok": True}

    # ---- the queue of things waiting on a human (§4) ----
    #
    # Here rather than in the console, per §5: "An API on audit_service for the
    # queue and its transitions, so the interface adopts it later rather than the
    # queue being built inside a UI that does not exist yet."

    @app.get("/v1/security/queue")
    def get_queue(state: str | None = Query(default=None),
                  audience: str = Query(default="deployment"),
                  limit: int = 100,
                  ident: auth.Identity = Depends(identity)):
        """Queue items and their current state."""
        require_read(None, ident)          # cross-tenant by nature
        conn = db.connect(config)
        try:
            security.ensure_tables(conn)
            ack_queue.ensure_tables(conn)
            rows = ack_queue.items(conn, state=state, audience=audience,
                                   limit=max(1, min(limit, 500)))
        except ack_queue.QueueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        finally:
            conn.close()
        return {"items": rows, "states": list(ack_queue.STATES)}

    @app.get("/v1/security/queue/backlog")
    def get_backlog(older_than_hours: float = Query(default=0.0),
                    audience: str = Query(default="deployment"),
                    ident: auth.Identity = Depends(identity)):
        """How much is waiting, and for how long.

        §4: "A queue whose backlog is invisible is a log." This is the one number
        that cannot be satisfied by sending more email.
        """
        require_read(None, ident)
        conn = db.connect(config)
        try:
            security.ensure_tables(conn)
            ack_queue.ensure_tables(conn)
            return ack_queue.backlog(conn, older_than_hours=older_than_hours,
                                     audience=audience)
        finally:
            conn.close()

    @app.get("/v1/security/incidents/{incident_id}/history")
    def get_incident_history(incident_id: int,
                             ident: auth.Identity = Depends(identity)):
        """Every transition for one item, oldest first — including refusals."""
        require_read(None, ident)
        conn = db.connect(config)
        try:
            security.ensure_tables(conn)
            ack_queue.ensure_tables(conn)
            return {"incident_id": incident_id,
                    "state": ack_queue.current_state(conn, incident_id),
                    "history": ack_queue.history(conn, incident_id)}
        finally:
            conn.close()

    @app.post("/v1/security/queue/transition")
    def post_transition(body: dict, ident: auth.Identity = Depends(identity)):
        """Move one item along the procedure. Append-only.

        The ACTOR is taken from the verified token, never from the body. A queue
        whose actor is self-reported records who the caller SAID they were, which
        is worth nothing a year later — and this is the table that exists to
        answer "who approved this".
        """
        require_read(None, ident)
        try:
            incident_id = int(body.get("incident_id"))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="incident_id is required")
        state = str(body.get("state") or "")
        actor = ident.user or ""
        if not actor:
            raise HTTPException(status_code=403, detail="the token carries no subject")

        conn = db.connect(config)
        try:
            security.ensure_tables(conn)
            ack_queue.ensure_tables(conn)
            out = ack_queue.transition(conn, ack_queue.Transition(
                incident_id=incident_id, state=state, actor=actor,
                reason=str(body.get("reason") or ""),
                # The administrator asserting the confirmation is the
                # authenticated caller, not a name typed into the body.
                asserted_by=actor if state == ack_queue.CUSTOMER_CONFIRMED else "",
                counterparty=str(body.get("counterparty") or ""),
                evidence=str(body.get("evidence") or "")))
        except ack_queue.QueueError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        finally:
            conn.close()
        audit_the_auditors("incident_transition", ident, None,
                           {"id": incident_id, "from": out["from_state"], "to": state})
        return out

    # ---- security: rules (the rule builder's backend, §11) ----
    @app.get("/v1/security/rules")
    def get_rules(tenant: str | None = Depends(tenant_param), ident: auth.Identity = Depends(identity)):
        require_read(tenant, ident)
        store = security.RulesStore(lambda: db.connect(config))
        try:
            store.seed_defaults()  # ensure the global default pack exists
            effective = [dataclasses.asdict(r) for r in store.rules_for(tenant)]
            defaults = store.list_rules(security.GLOBAL)
            overrides = store.list_rules(tenant) if tenant else []
            # What the page lists: switched-off rules included, each saying
            # whether it is a built-in, an override or the tenant's own (F14).
            listed = store.listing(tenant)
        finally:
            store.close()
        # Whether an auto_disable rule actually removes anybody. The rules
        # engine (audit-rules) is a different process/container from this API,
        # so this is read from the SAME two variables (AUDIT_ENFORCER_URL,
        # AUDIT_ENFORCER_SECRET) through the same predicate the engine wires
        # its enforcer with — the deployment sets them on both containers.
        caps = {"auto_disable": enforcer_mod.is_configured(config)}
        return {"effective": effective, "defaults": defaults, "overrides": overrides,
                "listed": listed, "capabilities": caps}

    @app.put("/v1/security/rules")
    def put_rule(body: dict, tenant: str | None = Depends(tenant_param),
                 ident: auth.Identity = Depends(identity)):
        require_read(tenant, ident)
        try:
            rule = Rule.from_dict(body)  # validate + normalise the DSL (S6)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"invalid rule: {e}")
        store = security.RulesStore(lambda: db.connect(config))
        try:
            # The PARSED rule, not the raw body: blank "any" fields stored as
            # null, unknown keys dropped, defaults filled. Storing the body kept
            # '' and the rule never fired.
            store.upsert_rule(tenant or security.GLOBAL, dataclasses.asdict(rule))
        finally:
            store.close()
        audit_the_auditors("rule_edit", ident, tenant, {"rule_id": body.get("id")})
        return {"ok": True}

    @app.delete("/v1/security/rules/{rule_id}")
    def delete_rule(rule_id: str, tenant: str | None = Depends(tenant_param),
                    ident: auth.Identity = Depends(identity)):
        require_read(tenant, ident)
        store = security.RulesStore(lambda: db.connect(config))
        try:
            deleted = store.delete_rule(tenant or security.GLOBAL, rule_id)
            # A built-in this tenant never changed has nothing of its own to
            # reset: say so (409) rather than "not found" for a rule that is
            # plainly on the page (F14). Switch it off instead.
            builtin = (not deleted and tenant is not None
                       and store.has_rule(security.GLOBAL, rule_id))
        finally:
            store.close()
        if builtin:
            raise HTTPException(status_code=409, detail={
                "code": "builtin_unchanged",
                "message": "This built-in rule has not been changed here, so there is "
                           "nothing to reset. Switch it off instead."})
        if not deleted:
            raise HTTPException(status_code=404, detail="rule not found")
        audit_the_auditors("rule_delete", ident, tenant, {"rule_id": rule_id})
        return {"ok": True}

    @app.post("/v1/security/rules/validate")
    def validate_rule(body: dict, tenant: str | None = Depends(tenant_param),
                      ident: auth.Identity = Depends(identity)):
        """Replay a rule over the tenant's NEWEST matching events (oldest first).

        Response: ``{would_fire, events_examined, from_ts, to_ts, limit}`` —
        ``from_ts``/``to_ts`` are the first and last replayed event (ISO 8601,
        null when none matched), ``limit`` the most events a replay examines
        (AUDIT_VALIDATE_REPLAY_LIMIT).
        """
        require_read(tenant, ident)
        try:
            rule = Rule.from_dict(body)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"invalid rule: {e}")
        if rule.is_sequence:
            # A sequence needs its seal too (credential_guess: login_failure x5
            # THEN login_success). Filtering on the first action and outcome
            # never fetched the seal, so every sequence rule validated to 0
            # (S7). Both actions, no outcome filter: the engine applies the
            # outcome to the primary itself. action=None (any) fetches every
            # action in the category.
            acts = [rule.action, rule.then_action] if rule.action else []
            filters = {"category": rule.category, "actions": acts}
        else:
            filters = {"category": rule.category, "action": rule.action,
                       "outcome": rule.outcome}
        limit = max(1, int(config.validate_replay_limit))
        conn = db.connect(config)
        try:
            events = queries.query_ascending(conn, tenant, filters, limit=limit)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        finally:
            conn.close()
        noop = _Noop()
        eng = RulesEngine([rule], store=noop, notifier=noop, enforcer=noop)
        fired = sum(len(eng.feed({**ev, "tenant": tenant})) for ev in events)
        # The span actually replayed: the newest `limit` matching events, so
        # the page can say "over N events from X to Y" rather than "recent".
        return {"would_fire": fired, "events_examined": len(events),
                "from_ts": events[0]["ts"] if events else None,
                "to_ts": events[-1]["ts"] if events else None,
                "limit": limit}

    # Prometheus scrape endpoint, guarded by the same allowlist as the other
    # monitoring routes. Reports process and per-thread state so a stuck or
    # leaking service is visible to the same scraper that watches the core.
    from . import metrics as _fe_metrics
    _fe_metrics.install(app, "audit_service",
                        [drain_health.collect(lambda: db.connect(config))],
                        {"version": str("0.1.0")})

    return app


def main() -> None:  # pragma: no cover
    import uvicorn

    logging.basicConfig(level=logging.INFO)
    load_dotenv()
    config = Config()
    uvicorn.run(create_app(config), host=config.api_host, port=config.api_port)


if __name__ == "__main__":
    main()
