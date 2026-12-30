#!/usr/bin/env python3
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

"""Curated mutation harness: does the suite FAIL when the logic is wrong?

Each case names a source file, an exact snippet that must occur exactly once,
its mutant, and the test selector expected to kill it. One mutant at a time is
written into the working tree, only the selected tests run, and the original
bytes are ALWAYS restored (try/finally + SIGINT/SIGTERM). The harness refuses to
start if any target file has uncommitted changes, so it can never clobber work.

    python3 src/tests/mutation/run_mutations.py            # all cases
    python3 src/tests/mutation/run_mutations.py A03 A08    # some cases
    python3 src/tests/mutation/run_mutations.py --list

Exit status: 0 when every mutant is killed, 1 when any survived or errored.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = "src/audit_service/"
T = "src/tests/"


@dataclass
class Case:
    id: str
    file: str
    find: str
    replace: str
    tests: list
    what: str


CASES = [
    Case("A01", SRC + "envelope.py", "    return str(v)[:maxlen]", "    return str(v)",
         [T + "test_envelope.py", T + "test_fuzz_envelope.py"],
         "drop the column-width truncation of bounded text fields"),
    Case("A02", SRC + "envelope.py", 'if scope == "tenant" and not tenant:',
         'if scope == "global" and not tenant:', [T + "test_envelope.py"],
         "tenant-scoped envelope without a tenant accepted"),
    Case("A03", SRC + "envelope.py", 'target_name=_refuse_name(env.get("target_name")),',
         'target_name=env.get("target_name"),', [T + "test_envelope.py"],
         "filenames stored in the audit log again"),
    Case("A04", SRC + "envelope.py", "    if isinstance(v, bool):  # bool is an int subclass",
         "    if False:  # bool is an int subclass",
         [T + "test_envelope.py", T + "test_fuzz_envelope.py"], "boolean ts accepted as epoch 0/1"),
    Case("A05", SRC + "accountability.py", "rec.seq != prev_seq + 1", "rec.seq > prev_seq + 1",
         [T + "test_accountability.py", T + "test_fuzz_chain_retention.py"],
         "core chain: duplicate / replayed seq accepted"),
    Case("A06", SRC + "accountability.py", "rec.ts_micros <= prev_ts", "rec.ts_micros < prev_ts",
         [T + "test_accountability.py", T + "test_fuzz_chain_retention.py"],
         "core chain: equal ts accepted (monotonic guard off by one)"),
    Case("A07", SRC + "accountability.py",
         "if asserted_seq and (prev_seq is None or prev_seq < asserted_seq):",
         "if asserted_seq and prev_seq is not None and prev_seq < asserted_seq:",
         [T + "test_accountability.py"], "StaleRead not raised when the read saw nothing"),
    Case("A08", SRC + "chain.py", "        elif prev_hash != self.prev:", "        elif False:",
         [T + "test_chain_tamper.py", T + "test_fuzz_chain_retention.py"],
         "audit_log chain: link check dropped"),
    Case("A09", SRC + "chain.py", "if self.last_seq is not None and seq <= self.last_seq:",
         "if self.last_seq is not None and seq < self.last_seq:",
         [T + "test_fuzz_chain_retention.py", T + "test_retention_unit.py"],
         "audit_log chain: repeated seq accepted"),
    Case("A10", SRC + "retention.py", "            bound = min(bound, p.min_seq)",
         "            bound = bound", [T + "test_retention_unit.py", T + "test_fuzz_chain_retention.py"],
         "seq-prefix rule: holding a partition no longer cascades"),
    Case("A11", SRC + "retention.py", "    if months < 1:", "    if months < 0:",
         [T + "test_retention_unit.py", T + "test_fuzz_chain_retention.py"],
         "retention window of 0 months accepted (archives everything)"),
    Case("A12", SRC + "retention.py", "(today.month - 1) - months", "(today.month - 1) - months + 1",
         [T + "test_retention_unit.py", T + "test_fuzz_chain_retention.py"],
         "retention cutoff off by one month"),
    Case("A13", SRC + "drain_health.py", "if reason is None and age is not None and",
         "if age is not None and", [T + "test_drain_health_unit.py"],
         "a halted chain's frozen cursor also reads as a stale drain"),
    Case("A14", SRC + "drain_health.py", '+ ("WHERE tenant = ANY(%s) " if names is not None else "")',
         '+ ""', [T + "test_drain_health_unit.py"], "drain-health tenant scoping dropped"),
    Case("A15", SRC + "drain_health.py", "if age is not None and age > stale_after_s:",
         "if age is not None and age >= stale_after_s:", [T + "test_drain_health_unit.py"],
         "staleness boundary off by one"),
    Case("A16", SRC + "auth.py", "return admin_role in strip_reserved_roles(identity.roles_for(tenant))",
         "return admin_role in identity.all_roles()",
         [T + "test_audit_read_gate.py", T + "test_fuzz_auth.py"],
         "AUDIT_READ: admin of ANY tenant reads every tenant"),
    Case("A17", SRC + "auth.py", "if tenant is None or not str(tenant).strip():",
         "if tenant is None:", [T + "test_audit_read_gate.py", T + "test_fuzz_auth.py"],
         "AUDIT_READ: blank tenant treated as a tenant"),
    Case("A18", SRC + "auth.py", 'if header.get("alg") != "HS256":', "if False:",
         [T + "test_auth.py", T + "test_console_session_tokens.py", T + "test_fuzz_auth.py"],
         "JWT alg header no longer checked"),
    Case("A19", SRC + "auth.py", "if exp is not None and time.time() > float(exp) + leeway:",
         "if exp is not None and time.time() > float(exp) + leeway * 1000:",
         [T + "test_auth.py", T + "test_product_bugs_pinned.py"], "expired tokens accepted for hours"),
    Case("A20", SRC + "naming.py", "    return validated[:63]", "    return validated[:64]",
         [T + "test_naming.py"], "schema name longer than a Postgres identifier"),
    Case("A21", SRC + "puller.py", 'scope=("global" if tenant is None else "tenant"),',
         'scope=("tenant" if tenant is None else "global"),',
         [T + "test_accountability.py", T + "test_fuzz_envelope.py"],
         "core records written to the wrong chain"),
    Case("A22", SRC + "consumer.py", "            source.ack(poison_ids)\n", "            pass\n",
         [T + "test_consumer_unit.py"], "poison never acked (stream wedges)"),
    Case("A23", SRC + "consumer.py",
         "                self._reset_conn()  # rollback happens on close; force a fresh conn\n"
         "                return len(poison_ids)",
         "                self._reset_conn()  # rollback happens on close; force a fresh conn\n"
         "                source.ack(valid_ids)\n                return len(poison_ids)",
         [T + "test_consumer_unit.py"], "un-committed rows acked (silent loss)"),
]


def _git_clean(path: str) -> bool:
    r = subprocess.run(["git", "diff", "--quiet", "HEAD", "--", path], cwd=REPO)
    return r.returncode == 0


def _purge_bytecode(path: Path) -> None:
    """A mutant and its original are often the same size, and a restore lands in
    the same second: Python's mtime+size pyc check then keeps running the MUTANT
    after the source is restored. (This happened while building the harness and
    made later baselines fail.) So never write bytecode, and drop any that exists."""
    cache = path.parent / "__pycache__"
    for pyc in cache.glob(path.stem + ".*.pyc") if cache.is_dir() else []:
        pyc.unlink()


def _run(tests) -> int:
    env = dict(os.environ, PYTHONPATH="src", PYTHONDONTWRITEBYTECODE="1",
               FUZZ_ITERATIONS=os.environ.get("FUZZ_ITERATIONS", "100"))
    r = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider",
                        *tests], cwd=REPO, env=env, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=600)
    return r.returncode


def main(argv) -> int:
    if "--list" in argv:
        for c in CASES:
            print(f"{c.id}  {c.file}  {c.what}")
        return 0
    chosen = [c for c in CASES if not argv or c.id in argv]
    for c in chosen:
        if not _git_clean(c.file):
            print(f"REFUSING: {c.file} has uncommitted changes (commit or stash first)")
            return 2
        n = (REPO / c.file).read_text().count(c.find)
        if n != 1:
            print(f"BAD CASE {c.id}: snippet occurs {n} times in {c.file}")
            return 2

    results = []
    for c in chosen:
        path = REPO / c.file
        original = path.read_bytes()
        _purge_bytecode(path)
        if _run(c.tests) != 0:
            results.append((c, "ERROR (selected tests fail without the mutant)"))
            print(f"{c.id:4} {results[-1][1]}", flush=True)
            continue

        def _restore(*_a):
            path.write_bytes(original)
            raise SystemExit(130)
        old_int = signal.signal(signal.SIGINT, _restore)
        old_term = signal.signal(signal.SIGTERM, _restore)
        try:
            path.write_bytes(original.decode().replace(c.find, c.replace, 1).encode())
            rc = _run(c.tests)
        finally:
            path.write_bytes(original)
            _purge_bytecode(path)
            signal.signal(signal.SIGINT, old_int)
            signal.signal(signal.SIGTERM, old_term)
        status = "killed" if rc in (1, 2) else ("ERROR (no tests ran)" if rc == 5 else
                                                 "SURVIVED" if rc == 0 else f"ERROR rc={rc}")
        results.append((c, status))
        print(f"{c.id:4} {status:9} {c.file}: {c.what}", flush=True)

    killed = sum(1 for _, s in results if s == "killed")
    print(f"\n{killed}/{len(results)} killed")
    for c in chosen:
        assert _git_clean(c.file), f"{c.file} NOT restored"
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
