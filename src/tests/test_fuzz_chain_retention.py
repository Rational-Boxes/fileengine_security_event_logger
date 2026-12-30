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

"""Fuzz the integrity walkers and the retention window rules.

* ``chain.ChainWalker`` (audit_log chain; DB verifier + archiver + archive
  verifier): an intact chain of any length from any anchor verifies; ONE
  random tamper (content, link, delete, swap, replay of an old seq) is reported
  at exactly the first affected seq.
* ``accountability.verify_batch`` (core chain, consumer side): the same, with
  IntegrityBreak, plus the StaleRead hint.
* ``retention.select_droppable``: the seq-PREFIX rule — nothing dropped may hold
  a seq at or above any seq that stays — for random, interleaved, empty and
  out-of-range partitions.
* ``retention.cutoff_for``: first of a month exactly ``months`` back; refused
  for months < 1.

Bounded by FUZZ_ITERATIONS, seeded by FUZZ_SEED (see fuzz_util).
"""
from __future__ import annotations

import hashlib
from datetime import date, timedelta

import pytest

from audit_service.accountability import IntegrityBreak, StaleRead, verify_batch
from audit_service.chain import ChainWalker
from audit_service.hashing import compute_row_hash
from audit_service.retention import PartStat, cutoff_for, select_droppable

from . import fuzz_util as fz
from .test_accountability import make_chain, make_record


# ── ChainWalker ────────────────────────────────────────────────────────────

def _canon(r, i):
    return f'["e{i}",{r.randint(-2**63, 2**64)},"{fz.text(r, 8)}"]'.encode("utf-8", "surrogatepass")


def _build(canonicals, start_hash, start_seq):
    rows, prev = [], start_hash
    for k, c in enumerate(canonicals):
        h = compute_row_hash(prev, c)
        rows.append({"seq": start_seq + k, "prev": prev, "hash": h, "canonical": c})
        prev = h
    return rows


def _walk(rows, start_hash, after_seq):
    w = ChainWalker(start_hash, after_seq)
    for row in rows:
        w.step(seq=row["seq"], prev_hash=row["prev"], row_hash=row["hash"],
               canonical=row["canonical"])
    return w


def test_fuzz_chain_walker_reports_the_first_tampered_seq():
    salt = "chain-walker"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        n = r.choice([0, 1, 2, r.randint(3, 40)])
        anchored = r.random() < 0.5
        start_hash = hashlib.sha256(str(i).encode()).digest() if anchored else None
        after_seq = r.choice([0, 1, 10**6, 2**62]) if anchored else None
        first = (after_seq or 0) + 1
        rows = _build([_canon(r, k) for k in range(n)], start_hash, first)
        msg = fz.where(salt, i, (n, anchored, after_seq))

        w = _walk(rows, start_hash, after_seq)
        assert w.ok and w.checked == n, msg
        if n == 0:
            continue

        kind = r.choice(["content", "link", "hash", "delete", "swap", "replay", "anchor"])
        k = r.randrange(n)
        bad = [dict(x) for x in rows]
        if kind == "content":
            bad[k]["canonical"] += b" "
            expect = bad[k]["seq"]
        elif kind == "link":
            bad[k]["prev"] = b"\x00" * 32
            expect = bad[k]["seq"]
        elif kind == "hash":           # forged self-consistent row: next one breaks
            bad[k]["canonical"] += b"!"
            bad[k]["hash"] = compute_row_hash(bad[k]["prev"], bad[k]["canonical"])
            if k == n - 1:
                continue               # tail forgery is undetectable without a newer row
            expect = bad[k + 1]["seq"]
        elif kind == "delete":
            if k == n - 1:
                continue               # deleting the tail looks like a shorter chain
            del bad[k]
            expect = bad[k]["seq"]
        elif kind == "swap":
            if n < 2:
                continue
            k = min(k, n - 2)
            bad[k]["canonical"], bad[k + 1]["canonical"] = bad[k + 1]["canonical"], bad[k]["canonical"]
            bad[k]["hash"], bad[k + 1]["hash"] = bad[k + 1]["hash"], bad[k]["hash"]
            bad[k]["prev"], bad[k + 1]["prev"] = bad[k + 1]["prev"], bad[k]["prev"]
            expect = bad[k]["seq"]
        elif kind == "replay":         # a seq that does not ascend
            bad[k]["seq"] = bad[k - 1]["seq"] if k else (after_seq if anchored else None)
            if bad[k]["seq"] is None:
                continue
            expect = bad[k]["seq"]
        else:                          # walk an anchored chain from NULL, or vice versa
            w2 = _walk(rows, None if anchored else b"\x01" * 32, None)
            assert not w2.ok and w2.broken_seq == rows[0]["seq"], msg
            continue
        w = _walk(bad, start_hash, after_seq)
        assert not w.ok, f"{kind} at {k} not detected {msg}"
        assert w.broken_seq == expect, f"{kind} at {k}: got {w.broken_seq} want {expect} {msg}"


def test_a_row_at_or_below_the_anchor_is_named_as_such():
    w = ChainWalker(b"\x01" * 32, after_seq=100)
    assert w.step(seq=100, prev_hash=b"\x01" * 32, row_hash=b"x", canonical=b"") is False
    assert w.reason == "row predates the archive anchor"
    w = ChainWalker(None, None)
    c = b"[1]"
    h = compute_row_hash(None, c)
    assert w.step(seq=5, prev_hash=None, row_hash=h, canonical=c) is True
    assert w.step(seq=5, prev_hash=h, row_hash=compute_row_hash(h, c), canonical=c) is False
    assert w.reason == "seq is not ascending"


# ── verify_batch (the core's accountability chain) ─────────────────────────

def test_fuzz_verify_batch_alarms_on_every_single_break():
    salt = "verify-batch"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        n = r.randint(1, 25)
        start = r.choice([1, 2, 10**9, 2**62])
        ts0 = r.choice([0, 1, 1_756_296_000_123_456])
        chain = make_chain(n, start_seq=start, start_ts=ts0)
        msg = fz.where(salt, i, (n, start, ts0))
        verify_batch("t", chain, last_seq=None, last_hash=None, last_ts_micros=None)
        # Split anywhere: the second half resumes from the first half's tail.
        cut = r.randint(0, n)
        head, tail = chain[:cut], chain[cut:]
        last = head[-1] if head else None
        verify_batch("t", tail, last_seq=last.seq if last else None,
                     last_hash=last.hash if last else None,
                     last_ts_micros=last.ts_micros if last else None,
                     asserted_seq=chain[-1].seq if tail else None)

        kind = r.choice(["gap", "ts", "link", "content", "dup", "stale"])
        k = r.randrange(n)
        bad = list(chain)
        if kind == "gap":
            if k == 0 or k == n - 1:
                continue
            del bad[k]
        elif kind == "ts":
            if k == 0:
                continue
            o = bad[k]
            bad[k] = make_record(seq=o.seq, ts_micros=bad[k - 1].ts_micros - r.choice([0, 1, 2**40]),
                                 prev_hash=o.prev_hash)
        elif kind == "link":
            o = bad[k]
            bad[k] = make_record(seq=o.seq, ts_micros=o.ts_micros, prev_hash=b"\x07" * 32)
        elif kind == "content":
            bad[k].actor = bad[k].actor + "x"
        elif kind == "dup":
            bad.insert(k, bad[k])
        else:
            with pytest.raises(StaleRead):
                verify_batch("t", bad, last_seq=None, last_hash=None, last_ts_micros=None,
                             asserted_seq=chain[-1].seq + r.choice([1, 2**40]))
            continue
        with pytest.raises(IntegrityBreak):
            verify_batch("t", bad, last_seq=None, last_hash=None, last_ts_micros=None)
        if kind == "content":
            bad[k].actor = bad[k].actor[:-1]          # restore for the next iteration


# ── select_droppable: the seq-prefix rule ──────────────────────────────────

def _partitioned(r):
    """A random chain split into daily partitions the way the writer fills them:
    seq is unique and ascends with RECORD time, the partition key is EVENT time,
    so most rows land in order and some arrive late (a lower day than their seq
    neighbours). Returns (aged, kept) PartStats around a random cutoff day,
    including empty days and extreme seq bases."""
    days = r.randint(0, 14)
    base = r.choice([1, 2, 2 ** 62, 2 ** 63 - 10_000])
    stats = {d: [] for d in range(days)}
    d = 0
    for k in range(r.randint(0, 120) if days else 0):
        if r.random() < 0.08:
            d = min(days - 1, d + 1)
        day = d if r.random() > 0.12 else r.randint(0, days - 1)   # late / early rows
        stats[day].append(base + k)
    cut = r.randint(0, days)
    def ps(dd):
        seqs = stats[dd]
        return PartStat(f"p{dd}", date(2026, 8, 1) + timedelta(days=dd), len(seqs),
                        min(seqs) if seqs else None, max(seqs) if seqs else None)
    return [ps(dd) for dd in range(cut)], [ps(dd) for dd in range(cut, days)], stats, cut


def test_fuzz_select_droppable_keeps_a_strict_seq_prefix():
    salt = "select-droppable"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        aged, kept, stats, cut = _partitioned(r)
        kept_seqs = [p.min_seq for p in kept if p.rows]
        kept_min = min(kept_seqs) if kept_seqs else None
        msg = fz.where(salt, i, ([(p.rows, p.min_seq, p.max_seq) for p in aged], kept_min))
        drop, held = select_droppable(list(aged), kept_min)

        # A partition of the input lands in exactly one bucket.
        assert sorted(p.name for p in drop + held) == sorted(p.name for p in aged), msg
        assert drop == sorted(drop, key=lambda p: p.day) and held == sorted(held, key=lambda p: p.day), msg
        # Every row left behind (held or not aged) is strictly after every dropped row.
        stays = [p.min_seq for p in held if p.rows] + ([kept_min] if kept_min is not None else [])
        if stays:
            floor = min(stays)
            for p in drop:
                assert not p.rows or p.max_seq < floor, f"{p} dropped above {floor} {msg}"
        else:
            assert held == [], msg                   # nothing stays: everything aged goes
        # Empty partitions never hold anything back.
        assert all(p.rows for p in held), msg
        # Maximality: the dropped set is exactly the longest seq prefix made of
        # whole aged partitions — every aged partition entirely below the lowest
        # seq that must stay is dropped, so nothing is held back needlessly.
        all_seqs = sorted(s for dd, ss in stats.items() for s in ss)
        aged_day = {s: dd < cut for dd, ss in stats.items() for s in ss}
        prefix_end = next((s for s in all_seqs if not aged_day[s]), None)
        # Walk down: a partition straddling prefix_end lowers it to its own min.
        held_names = set()
        changed = True
        while changed and prefix_end is not None:
            changed = False
            for p in aged:
                if p.rows and p.name not in held_names and p.max_seq > prefix_end:
                    held_names.add(p.name)
                    prefix_end = min(prefix_end, p.min_seq)
                    changed = True
        assert {p.name for p in held} == held_names, msg


# ── cutoff_for ─────────────────────────────────────────────────────────────

def test_fuzz_cutoff_is_the_first_of_the_month_exactly_n_back():
    salt = "cutoff"
    r = fz.rng(salt)
    for i in range(fz.iterations()):
        today = date(r.randint(2, 9998), r.randint(1, 12), r.randint(1, 28))
        months = r.choice([1, 2, 3, 12, 13, 24, r.randint(1, 600)])
        msg = fz.where(salt, i, (today, months))
        try:
            c = cutoff_for(today, months)
        except ValueError:
            # Only a window reaching before year 1 may be refused.
            assert today.year * 12 + today.month - 1 - months < 12, msg
            continue
        assert c.day == 1, msg
        assert (today.year * 12 + today.month) - (c.year * 12 + c.month) == months, msg
        assert c <= today, msg


@pytest.mark.parametrize("months", [0, -1, -(2 ** 63), -(2 ** 64)])
def test_cutoff_refuses_a_non_positive_window(months):
    with pytest.raises(ValueError, match="at least 1"):
        cutoff_for(date(2026, 12, 30), months)


@pytest.mark.parametrize("months", [2 ** 63, 2 ** 64, 10 ** 6])
def test_cutoff_refuses_a_window_before_year_one(months):
    with pytest.raises((ValueError, OverflowError)):
        cutoff_for(date(2026, 12, 30), months)
