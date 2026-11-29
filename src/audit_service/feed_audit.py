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

"""Auditing the live feed's reads without flooding the log it watches (S9).

The Events tab polls /v1/audit/query every 5 s. Auditing each poll wrote 720
audit_read rows an hour per open tab, into the very log being watched. A feed
poll (``feed=1``) is instead:

  * the FIRST per (user, tenant): audited like any read, with ``feed: true``
    added to its detail, and it opens a window of ``window_s`` (10 minutes);
  * every later poll inside that window: counted, not written;
  * when the window has closed, ONE audit_read is written with
    ``{kind: "live_feed", polls: n, since, until}`` — ``polls`` is the number
    of feed reads after the audited one, ``since`` the window's first read and
    ``until`` its last (ISO 8601 UTC). A window with no further polls writes no
    summary: the first read already says everything.

WHEN THE SUMMARY IS WRITTEN. At the first of: the next feed poll by ANYONE
after the window has closed (every poll sweeps every expired window), the
background sweep (every ``sweep_interval_s``), or shutdown (``flush_all``, wired
to the app's shutdown). The one case that loses a count is the process dying
without a shutdown (SIGKILL, OOM): at most one window's worth of polls per
(user, tenant), and the opening read is always on the record.

Searches and exports are not feed reads and stay audited one row per call.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

log = logging.getLogger("audit_service.feed_audit")

DEFAULT_WINDOW_S = 600


class FeedAuditor:
    """Collapses feed polls per (user, tenant). Thread-safe.

    ``emit(user, tenant, action, detail)`` writes one audit row; it is called
    outside the lock and its failures are logged, never raised into the read.
    ``clock`` returns epoch seconds (a fake in tests).
    """

    def __init__(self, emit, *, window_s: int = DEFAULT_WINDOW_S, clock=time.time,
                 sweep_interval_s: float = 0):
        self.emit = emit
        self.window_s = window_s
        self.clock = clock
        self.sweep_interval_s = sweep_interval_s
        self._lock = threading.Lock()
        self._windows: dict = {}    # (user, tenant) -> {"since", "last", "polls"}
        self._sweeper: threading.Thread | None = None
        self._stop = threading.Event()

    @staticmethod
    def iso(t: float) -> str:
        return datetime.fromtimestamp(t, tz=timezone.utc).isoformat()

    # -- the read path -------------------------------------------------------
    def poll(self, user: str, tenant, detail: dict) -> str:
        """Record one feed poll. Returns "audited" or "counted"."""
        key = (user, tenant)
        with self._lock:
            now = self.clock()
            due = self._take_expired(now)
            w = self._windows.get(key)
            if w is None:
                self._windows[key] = {"since": now, "last": now, "polls": 0}
                outcome = "audited"
            else:
                w["polls"] += 1
                w["last"] = now
                outcome = "counted"
        self._emit_summaries(due)
        if outcome == "audited":
            self._safe_emit(user, tenant, "audit_read", {**detail, "feed": True})
        self._ensure_sweeper()
        return outcome

    # -- closing windows -----------------------------------------------------
    def flush_expired(self) -> int:
        """Write the summary of every closed window. Returns summaries written."""
        with self._lock:
            due = self._take_expired(self.clock())
        return self._emit_summaries(due)

    def flush_all(self) -> int:
        """Close every window now (shutdown). Returns summaries written."""
        with self._lock:
            due = list(self._windows.items())
            self._windows.clear()
        self._stop.set()
        return self._emit_summaries(due)

    def _take_expired(self, now: float) -> list:
        due = [(k, w) for k, w in self._windows.items() if now - w["since"] >= self.window_s]
        for k, _w in due:
            del self._windows[k]
        return due

    def _emit_summaries(self, due) -> int:
        n = 0
        for (user, tenant), w in due:
            if w["polls"] <= 0:
                continue
            self._safe_emit(user, tenant, "audit_read",
                            {"kind": "live_feed", "polls": w["polls"],
                             "since": self.iso(w["since"]), "until": self.iso(w["last"])})
            n += 1
        return n

    def _safe_emit(self, *args) -> None:
        try:
            self.emit(*args)
        except Exception:  # noqa: BLE001 — an audit write must not fail the read
            log.warning("failed to audit a live-feed read", exc_info=True)

    def _ensure_sweeper(self) -> None:
        if self.sweep_interval_s <= 0 or self._sweeper is not None or self._stop.is_set():
            return
        with self._lock:
            if self._sweeper is not None:
                return
            self._sweeper = threading.Thread(target=self._sweep_loop,
                                             name="feed-audit-sweep", daemon=True)
            self._sweeper.start()

    def _sweep_loop(self) -> None:
        while not self._stop.wait(self.sweep_interval_s):
            try:
                self.flush_expired()
            except Exception:  # noqa: BLE001
                log.warning("live-feed sweep failed", exc_info=True)
