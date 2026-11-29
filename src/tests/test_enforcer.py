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

Every ldap_manager outcome is driven through a REAL HTTP server on loopback, so
the request the enforcer sends (path, header, body) is what is asserted, not
what a mock was told to expect. Timeouts and refused connections are real too.
"""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from audit_service import enforcer as enf
from audit_service.enforcer import Enforcer, EnforcementResult, LdapManagerEnforcer


class _Server:
    """A one-route ldap_manager stand-in. `reply` is (status, body|bytes) or
    a callable; every request is kept in `seen`."""

    def __init__(self, reply=(200, {"suspended": True, "removed_roles": []}), delay=0.0):
        self.reply, self.delay, self.seen = reply, delay, []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n)
                outer.seen.append({"path": self.path, "headers": dict(self.headers),
                                   "body": json.loads(raw or b"null")})
                if outer.delay:
                    time.sleep(outer.delay)
                status, body = outer.reply
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                try:
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, *_a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def server():
    made = []

    def make(**kw):
        s = _Server(**kw)
        made.append(s)
        return s
    yield make
    for s in made:
        s.close()


def _suspend(e, **over):
    kw = dict(tenant="acme", subject="mallory@example.com",
              reason="exfil: A burst of reads", incident_id="42")
    kw.update(over)
    return e.suspend(**kw)


# ── the request ──────────────────────────────────────────────────────────────

def test_posts_the_contract_body_with_the_internal_secret(server):
    s = server(reply=(200, {"suspended": True, "uid": "mallory", "tenant": "acme",
                            "removed_roles": ["users", "editors"]}))
    _suspend(LdapManagerEnforcer(s.url, "s3cret"))
    (req,) = s.seen
    assert req["path"] == "/internal/users/suspend"
    assert req["headers"]["X-Internal-Auth"] == "s3cret"
    assert req["headers"]["Content-Type"].startswith("application/json")
    assert req["body"] == {"uid": "mallory@example.com", "tenant": "acme",
                           "reason": "exfil: A burst of reads", "incident_id": "42"}


def test_a_trailing_slash_on_the_url_does_not_double_up(server):
    s = server()
    _suspend(LdapManagerEnforcer(s.url + "/", "s"))
    assert s.seen[0]["path"] == "/internal/users/suspend"


def test_a_null_incident_id_is_sent_as_null(server):
    s = server()
    _suspend(LdapManagerEnforcer(s.url, "s"), incident_id=None)
    assert s.seen[0]["body"]["incident_id"] is None


def test_default_timeout_is_five_seconds():
    assert LdapManagerEnforcer("http://x", "s").timeout == 5


# ── the outcomes ─────────────────────────────────────────────────────────────

def test_suspended_is_disabled_with_the_removed_roles(server):
    s = server(reply=(200, {"suspended": True, "uid": "mallory", "tenant": "acme",
                            "removed_roles": ["users", "editors"]}))
    r = _suspend(LdapManagerEnforcer(s.url, "s"))
    assert r.action_taken == "disabled"
    assert r.detail["removed_roles"] == ["users", "editors"]
    assert r.detail["uid"] == "mallory"


def test_not_a_member_is_disabled_and_says_so(server):
    # Idempotent: the person has no standing in the tenant, which is the state
    # the suspension exists to reach. Recorded as such, with nothing removed.
    s = server(reply=(200, {"suspended": False, "reason": "not_a_member"}))
    r = _suspend(LdapManagerEnforcer(s.url, "s"))
    assert r.action_taken == "disabled"
    assert r.detail == {"suspended": False, "reason": "not_a_member", "removed_roles": []}


@pytest.mark.parametrize("code", ["service_principal", "last_administrator"])
def test_409_is_refused_with_the_code(server, code):
    s = server(reply=(409, {"detail": {"code": code}}))
    r = _suspend(LdapManagerEnforcer(s.url, "s"))
    assert r.action_taken == "disable_refused"
    assert r.detail == {"refusal": code}


def test_409_without_a_code_is_still_refused(server):
    s = server(reply=(409, b"not json"))
    r = _suspend(LdapManagerEnforcer(s.url, "s"))
    assert r.action_taken == "disable_refused"
    assert r.detail == {"refusal": "unknown"}


@pytest.mark.parametrize("status", [400, 401, 403, 404, 500, 503])
def test_any_other_status_is_failed(server, status):
    s = server(reply=(status, {"detail": "nope"}))
    r = _suspend(LdapManagerEnforcer(s.url, "s"))
    assert r.action_taken == "disable_failed"
    assert r.detail["error"] == f"http {status}"


@pytest.mark.parametrize("body", [b"not json", {"suspended": "yes"}, {"ok": True}, [1, 2]])
def test_a_200_that_does_not_say_suspended_is_failed(server, body):
    # Never "disabled" on a body that does not say so: the incident is the
    # record an administrator acts on.
    s = server(reply=(200, body))
    r = _suspend(LdapManagerEnforcer(s.url, "s"))
    assert r.action_taken == "disable_failed"


def test_a_timeout_is_failed(server):
    s = server(delay=1.5)
    t0 = time.monotonic()
    r = _suspend(LdapManagerEnforcer(s.url, "s", timeout=0.3))
    assert r.action_taken == "disable_failed"
    assert "timed out" in r.detail["error"] or "timeout" in r.detail["error"].lower()
    assert time.monotonic() - t0 < 1.4


def test_a_refused_connection_is_failed():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()                      # nothing listens here now
    r = _suspend(LdapManagerEnforcer(f"http://127.0.0.1:{port}", "s", timeout=1))
    assert r.action_taken == "disable_failed"
    assert r.detail["error"]


def test_no_tenant_is_failed_without_a_call(server):
    s = server()
    r = _suspend(LdapManagerEnforcer(s.url, "s"), tenant=None)
    assert r.action_taken == "disable_failed" and s.seen == []


def test_no_subject_is_failed_without_a_call(server):
    s = server()
    r = _suspend(LdapManagerEnforcer(s.url, "s"), subject="")
    assert r.action_taken == "disable_failed" and s.seen == []


def test_injected_transport_is_used():
    calls = []

    def transport(url, body, headers, timeout):
        calls.append((url, json.loads(body), headers, timeout))
        return 200, json.dumps({"suspended": True, "removed_roles": ["users"]}).encode()

    r = _suspend(LdapManagerEnforcer("http://lm:8093", "s", timeout=2, transport=transport))
    assert r.action_taken == "disabled"
    (url, body, headers, timeout), = calls
    assert url == "http://lm:8093/internal/users/suspend"
    assert headers["X-Internal-Auth"] == "s" and timeout == 2
    assert body["uid"] == "mallory@example.com"


def test_a_transport_that_raises_is_failed():
    def transport(*_a):
        raise OSError("boom")
    r = _suspend(LdapManagerEnforcer("http://lm", "s", transport=transport))
    assert r.action_taken == "disable_failed" and "boom" in r.detail["error"]


# ── the default, and building from configuration ────────────────────────────

def test_the_default_enforcer_is_unavailable_never_disabled():
    r = _suspend(Enforcer())
    assert r == EnforcementResult("disable_unavailable", {})
    assert Enforcer().configured is False
    assert LdapManagerEnforcer("http://x", "s").configured is True


class _Cfg:
    def __init__(self, url="", secret="", timeout=5.0):
        self.enforcer_url, self.enforcer_secret, self.enforcer_timeout_s = url, secret, timeout


@pytest.mark.parametrize("url,secret", [("", ""), ("http://lm:8093", ""), ("", "s"),
                                        ("  ", "s"), ("http://lm:8093", "  ")])
def test_from_config_needs_both(url, secret):
    e = enf.from_config(_Cfg(url, secret))
    assert type(e) is Enforcer


def test_from_config_builds_the_real_one():
    e = enf.from_config(_Cfg("http://lm:8093", "s", 3.0))
    assert isinstance(e, LdapManagerEnforcer)
    assert e.url == "http://lm:8093" and e.secret == "s" and e.timeout == 3.0


def test_config_reads_the_env(monkeypatch):
    from audit_service.config import Config
    monkeypatch.setenv("AUDIT_ENFORCER_URL", "http://ldap-manager:8093")
    monkeypatch.setenv("AUDIT_ENFORCER_SECRET", "abc")
    c = Config()
    assert c.enforcer_url == "http://ldap-manager:8093"
    assert c.enforcer_secret == "abc"
    assert c.enforcer_timeout_s == 5
    assert enf.is_configured(c) is True
    monkeypatch.delenv("AUDIT_ENFORCER_SECRET")
    assert enf.is_configured(Config()) is False


def test_the_secret_is_not_in_the_repr():
    assert "s3cret" not in repr(LdapManagerEnforcer("http://x", "s3cret"))
