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

"""The query API's 422 must always serialise (brief §5, cross-cutting FastAPI fix)."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from audit_service import api, auth
from audit_service.config import Config


@pytest.mark.parametrize("raw", [b"NaN", b"[NaN]", b'"\\ud800"', b"[" * 5000 + b"]" * 5000])
def test_an_unserialisable_post_body_is_a_422_not_a_500(raw):
    """The default 422 echoed NaN / a lone surrogate / a deep structure back and
    failed to serialise it. Measured before the fix: 500 for all four on
    /v1/security/queue/transition with an authenticated caller."""
    app = api.create_app(Config())
    route = next(r for r in app.routes if getattr(r, "path", "") == "/v1/security/queue/transition")
    ident_dep = route.dependant.dependencies[0].call
    app.dependency_overrides[ident_dep] = lambda: auth.Identity(
        user="u", roles_by_tenant={"acme": ["administrators"]})
    c = TestClient(app, raise_server_exceptions=False)
    r = c.post("/v1/security/queue/transition", content=raw,
               headers={"Content-Type": "application/json"})
    assert r.status_code == 422, r.status_code
    assert isinstance(r.json()["detail"], list)
