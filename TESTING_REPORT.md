# audit_service — testing report (2026-12-30)

Branch `test/hardening-mutation-fuzz`, cut from local `main` (6a9adfd). Tests only:
no file under `src/audit_service/` was changed.

## Scope and how to run

```sh
PYTHONPATH=src python3 -m pytest src/tests -q                  # whole suite
python3 src/tests/mutation/run_mutations.py                    # mutation harness (all cases)
python3 src/tests/mutation/run_mutations.py A05 A08            # selected cases; --list to list
FUZZ_ITERATIONS=1000 FUZZ_SEED=7 PYTHONPATH=src python3 -m pytest src/tests -q -k fuzz
```

* `FUZZ_ITERATIONS` (default 200) bounds every fuzz loop; `FUZZ_SEED` (default 20261230)
  seeds it. Every fuzz failure message carries the seed and iteration index.
* The mutation harness refuses to start if a target file has uncommitted changes. It runs
  the selected tests once unmutated (a failing baseline is reported as ERROR, not as a
  kill), applies one mutant, runs them again, and restores the original bytes in
  `try/finally` and on SIGINT/SIGTERM. It runs with `PYTHONDONTWRITEBYTECODE=1` and
  deletes the target's `.pyc`. Reason: a mutant and its original are often the same
  size, and a restore within the same second left Python running the cached MUTANT
  bytecode. That happened once while the harness was being built, and later baselines
  failed against source that was already clean.

## Baseline vs after

| | passed | failed | skipped | xfailed (strict) |
|---|---|---|---|---|
| baseline (`main`) | 433 | 0 | 146 | 0 |
| after | 477 | 0 | 146 | 23 |

**Not run:** the 146 skips are all live suites. The brief said Postgres :5434 and
Redis :6379 were up, but they were not: no `postgres-db-1` or Redis container exists, and
both ports refuse connections. They were left stopped, as the brief requires. Every skip
reason was checked and is truthful: `Postgres not reachable` / `Redis not reachable`, plus
`test_global_chain_lifecycle`, which is opt-in. Its reason now names its switch,
`AUDIT_TEST_DISPOSABLE_DB=1`.

Live suites that need Postgres (+Redis): `test_accountability_retention_live`,
`test_api_live`, `test_chain_concurrency_live`, `test_chain_live`, `test_consumer_live`
(Redis), `test_drain_health`, `test_publisher` (Redis), `test_puller`, `test_queue_live`,
`test_rechain_live`, `test_retention_lifecycle_live` (also `AUDIT_TEST_S3_*`),
`test_security_live`, `test_writer_live`. `scripts/e2e_*.py` need the whole stack and were
not run.

## Short-circuit findings

| file:line (original) | problem | fix |
|---|---|---|
| `test_chain_tamper.py:54-66` | `_verify` was the test's own copy of the linkage rule ("mirrors verify.verify_chain"), so all 5 tests checked that copy. With the production `ChainWalker` link check deleted they still passed (5 passed, measured). | `_verify` now drives `chain.ChainWalker`, the walker `verify_chain` and the archiver use. Delete/reorder now assert the exact broken seq. Under the same mutant, 3 fail. |
| `test_hashing.py:37` | `_canon() == _canon()` only shows that one process agrees with itself. | Added `test_canonical_row_and_genesis_hash_are_pinned`: the exact canonical bytes and SHA-256, plus the check that prev_hash is prepended. |
| `test_health_endpoints.py:45` | `/readyz` test accepts either 200 or 503, so it could not catch a wrong verdict. | Kept as a "well-formed" test. Added 3 deterministic readyz tests: DB down → 503; healthy → 200; halted chain → 503 (`test_drain_health_unit.py`). |
| `test_consumer_live.py:118` | "redelivery" test re-reads the pending list (`'0'`) itself. The product never does that (BUG-A6), so the test measures only the writer's idempotency. | Docstring corrected. The product behaviour is pinned hermetically. |
| `test_drain_health.py` (all), `test_consumer_live.py` (all) | The only tests of drain-health scoping, the healthy verdict and the consumer's ack discipline are live-only. Without infra, mutants A13–A15 and A22–A23 survived. | `test_drain_health_unit.py` (fake cursor: tenant filter SQL, empty selection, halt and stale independence, boundary) and `test_consumer_unit.py` (fake consumer group with a pending list). |
| `test_envelope.py:95` | Truncation was tested only for `actor`/`action`. The `_s` width cap on `target_uid`/`source_iface`/`source_addr`/`request_id` was untested, and A01 survived. | `test_fuzz_oversized_fields_are_truncated_to_the_column_width`. |
| `test_accountability.py:238` | The duplicate-record test is also caught by the ts guard, so it never isolated the seq-contiguity check (A05 survived). | `test_a_reused_seq_is_an_integrity_break_even_when_ts_and_link_are_valid`. |
| (none) | The bool-ts guard had no test (A04). | `test_a_boolean_ts_is_refused_not_read_as_epoch_0_or_1`. |
| `test_rules.py:221,233` | No assertion: the tests passed as long as the constructor did not raise. | Assert the constructed rule's fields. |
| `test_retention_lifecycle_live.py:286` | Skip reason did not say how to opt in. | Names `AUDIT_TEST_DISPOSABLE_DB=1`. |
| `test_chain_concurrency_live.py:215` (not changed) | Verifies the WHOLE shared `audit_log_global`, so rows left by other suites can fail it (false failure, the shared-DB trap). | Not changed: it is live-only and could not be run here. Recommendation: scope it to the rows it wrote, or run it on a disposable DB. |
| `test_accountability.py:163,168,182` (reviewed, OK) | No `assert`. | Acceptable: `verify_batch` raises on any break, so a regression fails the test. |

## Mutation results (23 cases, final run: 23 killed / 0 survived)

"Pre-existing" shows whether the tests on `main` killed the mutant, with only the
selectors that existed before this pass.

| id | file | mutation | killing test(s) | pre-existing | final |
|---|---|---|---|---|---|
| A01 | envelope.py | drop `_s` width truncation | test_fuzz_envelope (widths) | survived | killed |
| A02 | envelope.py | tenant scope check flipped to global | test_envelope | killed | killed |
| A03 | envelope.py | stop dropping `target_name` | test_envelope | killed | killed |
| A04 | envelope.py | bool ts guard off | test_envelope (new bool test) | survived | killed |
| A05 | accountability.py | seq `!=` → `>` (reuse accepted) | test_accountability (new reuse test) | survived | killed |
| A06 | accountability.py | ts `<=` → `<` | test_accountability | killed | killed |
| A07 | accountability.py | StaleRead skipped on an empty read | test_accountability | killed | killed |
| A08 | chain.py | link check dropped | test_chain_tamper (rewritten), fuzz | survived | killed |
| A09 | chain.py | seq `<=` → `<` (repeat accepted) | test_fuzz_chain_retention | survived | killed |
| A10 | retention.py | holding no longer lowers the bound | test_retention_unit | killed | killed |
| A11 | retention.py | 0-month window accepted | test_retention_unit | killed | killed |
| A12 | retention.py | cutoff off by one month | test_retention_unit | killed | killed |
| A13 | drain_health.py | halted cursor counted as stale | test_drain_health_unit | survived* | killed |
| A14 | drain_health.py | tenant filter dropped | test_drain_health_unit | survived* | killed |
| A15 | drain_health.py | `>` → `>=` stale boundary | test_drain_health_unit | survived* | killed |
| A16 | auth.py | AUDIT_READ uses union of all tenants | test_audit_read_gate | killed | killed |
| A17 | auth.py | blank tenant treated as tenant | test_audit_read_gate | killed | killed |
| A18 | auth.py | JWT `alg` check off | test_auth / console tokens | killed | killed |
| A19 | auth.py | expiry leeway ×1000 | test_auth | killed | killed |
| A20 | naming.py | schema name cap 63 → 64 | test_naming | killed | killed |
| A21 | puller.py | global/tenant scope swapped | test_accountability | killed | killed |
| A22 | consumer.py | poison never acked | test_consumer_unit | survived* | killed |
| A23 | consumer.py | un-committed rows acked | test_consumer_unit | survived* | killed |

\* The live suites would probably kill these where Postgres and Redis exist. That was
not verified here.

No equivalent mutants were kept. One candidate was rejected as equivalent: removing
`strip_reserved_roles` in `has_audit_read`. A reserved `admin_role` is already refused
earlier in the function, and a non-reserved one is unaffected by the strip.

## Fuzz targets

All are seeded and bounded. "x/4" means `FUZZ_ITERATIONS // 4`, because each case there is slower.

| target (test) | iterations | out-of-range classes mixed in | result |
|---|---|---|---|
| `parse_envelope`: row fits the table or `InvalidEnvelope` (`test_fuzz_envelope`) | 200 | missing fields, wrong types, unhashables, huge ints 2**63/2**64, NaN/±inf, 100k strings, NUL, lone surrogates, traversal, homoglyphs, deep JSON (500), bad ISO dates | pass (pinned classes A1–A4 recognised, all else must hold) |
| bounded-field truncation at width−1/width/width+1/10×/100k | 200 | empty, max+1, 100k | pass |
| numeric/ISO ts round-trip | 200 | epoch 0 … 2100, fractional | pass |
| `puller._to_audit_row` scope/name/detail | 200 | 300-char actor/tenant, unknown category/target types, seq up to 2**62 | pass (widths = BUG-A5) |
| `ChainWalker`: single tamper reported at exact seq | 200 | empty chains, anchors at 0/2**62, content/link/forgery/delete/swap/replay/anchor mismatch | pass |
| `verify_batch` | 200 | seq bases 1…2**62, ts 0, split resumes, gap/ts/link/content/dup/stale | pass |
| `select_droppable` seq-prefix (exact expected held set) | 200 | empty days, late rows, seq bases up to 2**63−10k, 0–14 partitions | pass |
| `cutoff_for` | 200 + params | months 0, −1, −2**63, −2**64, 2**63, 2**64, years 2…9998 | pass |
| drain `snapshot` + `is_healthy` scoping | 200 | hostile tenant names (NUL, 300 chars), negative/huge ages, empty selection, absent tenants | pass (inf age = BUG-A9) |
| consumer batches ack exactly once | x/4 | non-dict JSON, bad codes, 100k event ids, empty batches | pass |
| `verify_jwt` forged/unsigned | 200 | wrong key, alg none/HS512/None, extra/missing segments, 100k, NUL, flipped sig byte, random bytes | pass |
| `verify_jwt` signed well-formed claims | 200 | random tenants/roles, list-shaped roles without audience | pass |
| `has_audit_read` grant rule | 200 | homoglyph/case/space/NUL role variants, reserved names, blank/None/traversal tenants | pass |

## Product bugs found (were pinned `xfail(strict=True)` in `test_product_bugs_pinned.py`; all resolved, see below)

| id | bug | impact |
|---|---|---|
| BUG-A1 | An unhashable `category`/`outcome`/`target_type` raises `TypeError`, not `InvalidEnvelope`. | `process()` aborts before ANY ack, so every valid event in that read batch is lost (with A6). |
| BUG-A2 | A numeric `ts` outside time_t range, or NaN/inf, raises `OverflowError`/`ValueError`. | Same as A1. |
| BUG-A3 | NaN/Infinity in `detail` is canonicalised to the bare token `NaN`. | A JSONB insert rejects it, so the batch fails (Postgres behaviour; not re-verified here). |
| BUG-A4 | A NUL byte in a text field is accepted. | PG text rejects NUL, so the batch fails. |
| BUG-A5 | `puller._to_audit_row` copies `source_iface` (VARCHAR 16), `source_addr` and `target_uid` (64) unbounded. | The known dev drain stall since 2026-09-22 (`cli:e2e_1790112576`, 18 chars) retries forever. |
| BUG-A6 | A failed write is never retried. `RedisAuditSource.read` only reads `'>'` and nothing ever re-reads the pending list, so the docstring's "retried on the next delivery" does not happen. | Any transient DB error silently drops the batch's security events (they stay in the PEL). **Highest severity.** |
| BUG-A7 | A non-UTF-8 payload raises `UnicodeDecodeError` inside `read()`. | The whole read batch is lost to the PEL. |
| BUG-A8 | Signed tokens: `exp: "nan"` never expires. A non-numeric `exp`, a non-object payload or non-list roles give a 500, not a 401. | Needs the signing secret, so low severity. |
| BUG-A9 | `is_healthy` raises `OverflowError` on an infinite age (`int(inf)`), and readyz's catch-all then reports the drain as ready. | Edge case (PG17 infinite intervals). |

**Suspected, not verified (no database), since CONFIRMED and fixed (BUG-A10 below):** JSONB normalises numbers, so `1e20` reads back
as `100000000000000000000`. If so, `canonical_json(detail)` at verify time would differ
from the text hashed at insert, and a row whose detail holds an exponent-form float would
be reported as tampered. Check this on a live Postgres before relying on it.
Cosmetic: `ChainWalker` names a non-positive seq with no anchor "predates the archive
anchor" (`after_seq or -1`); real seqs are ≥ 1.

## Remaining gaps and recommendations

* Run the live suites on a disposable Postgres + Redis. The writer, the puller, retention
  and the API query paths are only exercised there.
* Fix A6 first. Read `'0'` (or XAUTOCLAIM) at startup and after a failed cycle. Then
  treat A1/A2/A4/A7 as poison: catch any exception per message in `process()`, and decode
  with errors handled.
* Bound the accountability mapping to the column widths (A5), and decide whether over-long
  values are truncated or refused.
* Scope `test_global_chain_is_locked_too` to its own rows.


## Resolved (fix/hardening-findings, 2026-12-30)

Every strict-xfail pin above is now an ordinary passing test asserting the correct
behaviour. None were deleted.

| id | fix (file: one line) |
|---|---|
| BUG-A6 | `consumer.py`: re-reads its own PEL (`XREADGROUP 0`) at start and after any failed cycle. Every `AUDIT_CLAIM_INTERVAL_S` it XAUTOCLAIMs entries idle for `AUDIT_CLAIM_MIN_IDLE_MS` (the folder_actions `claim_stale` pattern). Retried rows are written one per transaction. A row whose write fails while a fresh connection still answers `SELECT 1` counts an attempt, and after `AUDIT_MAX_WRITE_ATTEMPTS` it goes to `AUDIT_DEAD_LETTER_STREAM` (raw payload, reason, attempts; CRITICAL log). A DB or core outage counts nothing. `run_forever` backs off after a failed cycle. |
| BUG-A1 / A2 | `envelope.py`: `_code()` maps an unhashable code to "unknown". A non-finite or out-of-range numeric ts is `InvalidEnvelope`. `consumer._parse_all` also treats ANY parser exception as poison for that entry alone, dead-lettered. |
| BUG-A7 | `consumer.RedisAuditSource._parse`: undecodable bytes or JSON give `{}` (poison), never a `read()` failure. The raw bytes are kept in the dead-letter entry. |
| BUG-A3 | `envelope._clean_json`: NaN/Infinity anywhere in detail is `InvalidEnvelope`. A deeply nested detail (RecursionError) is too. |
| BUG-A4 | `envelope._clean`: NUL and lone surrogates are replaced with U+FFFD in every text column and in every detail key and string. They are REFUSED in `tenant`, because a rewritten tenant would route to another schema. |
| BUG-A5 | `puller._to_audit_row`: `target_uid`, `source_iface` and `source_addr` are clamped to 64, 16 and 64 characters. |
| BUG-A8 | `auth.py`: `_exp_seconds` refuses a non-finite, non-numeric or bool exp. A non-object payload or non-list role values are `AuthError` (401). Both the tenant and the console paths are covered. |
| BUG-A9 | `drain_health.is_healthy`: an infinite or NaN age reports NOT ready, with no exception. |
| API-422 (new; brief §5) | `api._install_validation_handler`: FastAPI's 422 echoed the input, so a NaN, a lone surrogate or a 5000-deep POST body to `/v1/security/queue/transition` or `/v1/security/incidents/{id}/status` was a **500** for an authenticated caller (measured, all four). It is now the same `{"detail": [...]}` 422 with the echo made JSON-safe (`test_api_validation.py`). |
| BUG-A10 (new, was "suspected") | `envelope._clean_json`: a detail float of 1e16 or more is stored as the integer JSONB prints back. Measured on the dev Postgres: `'{"big":1e+20}'::jsonb` reads back as `100000000000000000000`, so the row verified as TAMPERED. A live regression test now runs `verify_chain` over such a row. |

Also: `AUDIT_CONTRACT.md` "Delivery semantics" now describes the retry and the
dead-letter stream. The test fake (`_FakeRedis`) gained XAUTOCLAIM and XADD. The
envelope fuzz no longer tolerates the A1–A4 classes, and now also fails on lone
surrogates and NUL in detail. The core-record fuzz now asserts the A5 widths.

New mutants A24–A38 cover the fixes. A01, A19, A22 and A23 were re-pointed at the
changed code. **Final run: 38/38 killed.**

### Test counts after

| run | passed | failed | skipped |
|---|---|---|---|
| offline (PG/Redis unreachable) | 514 | 0 | 149 (all "not reachable" live suites) |
| live: dev Postgres :5434 + Redis :6379 (`.env`) | 645 | 0 | 18 (16 S3 variants, run separately below; 2 opt-in) |
| live S3 variants: dev MinIO :9000, throwaway bucket `fixverify-audit-<ts>`, created and deleted (43 objects) | 32 (retention files) | 0 | 2 |
| fuzz, default seed + `FUZZ_ITERATIONS=1000` with seeds 7 and 99 | 22 each | 0 | 0 |

Live therefore: everything ran except the 2 `test_global_chain_lifecycle` cases. They
drop partitions of the SHARED `public.audit_log_global` and stay opt-in
(`AUDIT_TEST_DISPOSABLE_DB=1`), so they were not run against the shared dev DB.
`scripts/e2e_*.py` need the core and were not run (the core is stopped). New live
tests: pending-list replay after a transient DB failure; dead-lettering plus
XAUTOCLAIM on real Redis; NUL and surrogates stored, with the 1e20 detail verifying.

### Deploy notes

* New optional env keys, all defaulted: `AUDIT_MAX_WRITE_ATTEMPTS` (5),
  `AUDIT_CLAIM_MIN_IDLE_MS` (300000), `AUDIT_CLAIM_INTERVAL_S` (60), and
  `AUDIT_DEAD_LETTER_STREAM` (`<FILEENGINE_AUDIT_STREAM>:dead`, i.e.
  `fileengine:audit:dead`). Nothing is refused at startup.
* On the first start after deploy, the consumer REPLAYS whatever is in
  `audit-writer`'s pending list. If production has stranded entries from earlier
  failed writes (BUG-A6), they will now be written, or dead-lettered if they cannot
  be. Check `XPENDING fileengine:audit audit-writer` before deploying, and watch the
  dead-letter stream and the CRITICAL "AUDIT EVENT NOT RECORDED" log afterwards.
  Nothing trims the dead-letter stream.
* A core record whose `source_iface` is over 16 characters is now written,
  truncated. The dev drain stall (`cli:e2e_1790112576`) should clear by itself.
* Tokens with a malformed `exp` (`"nan"`, a non-number) or a non-list role value
  are now refused with 401. Before, they were accepted forever or gave a 500. No
  issuer in the workspace sends those shapes.

### Still open

* `puller._to_audit_row` canonicalises the core's own `detail` with the same
  float form. A core detail holding a float of 1e16 or more would hit BUG-A10 on
  the accountability path. Whether the core ever emits such floats was not checked,
  so this was left alone;
  the fix is to route it through `envelope._clean_json`.
* The dead-letter stream has no reader or replay tool. Re-publishing an entry is
  manual (`XADD fileengine:audit * payload <payload>` after fixing it).
* Attempt counts are in memory. A restart resets them, which allows up to
  `AUDIT_MAX_WRITE_ATTEMPTS` more tries per restart. That is bounded, not lossy.
* `test_chain_concurrency_live.py` still verifies the whole shared global table
  (recommendation above unchanged). It passed on dev today.

### Decisions needed

None. Replacing NUL and surrogates, rather than refusing them, follows the
module's stated rule that a security event must not be lost over one bad
character. Refusing them in `tenant` follows from schema routing.

## Resolved: decision 1, the tenant name rule (2026-12-30)

The user's decision: a tenant name taken from a request is a tenant only if it fully
matches `[a-z0-9_]+`. A case variant is lower-cased first, and the value must be ASCII
(otherwise `str.lower` folds KELVIN SIGN U+212A onto `k`). Anything else fails closed
and is never passed through. `naming.valid_tenant_name` is a verbatim copy of the
helper in the doors' shared `tenant_access.py`.

| where | change (file: one line) |
|---|---|
| API `tenant` query parameter (all nine routes: query, export, verify, incidents, incident status, rules get/put/delete/validate) | `api.tenant_param` dependency: absent or blank keeps its meaning (cross-tenant), a tenant name is lower-cased, anything else is **400** `tenant is not a valid tenant name` |
| queued envelope, `scope=tenant` | `envelope.parse_envelope`: the tenant must pass the rule and is lower-cased. Otherwise `InvalidEnvelope`, so the entry is **dead-lettered** (kept with a CRITICAL log, never dropped) instead of written to a schema a rewrite would pick |
| `scope=global` envelopes | unchanged: their `tenant` is a data column, not a schema selector |
| `naming.schema_for_tenant` | **unchanged on purpose**. The puller drains every tenant in the core's registry, which still holds legacy ids such as `filenginetest-drive`. The core named that schema `tenant_filenginetestdrive`, and refusing the id here would stop its accountability history being recorded. Request-borne names are checked before they reach it |

Tests: `src/tests/test_tenant_name_rule.py` (51; includes a fuzz target against an
independent oracle and a dead-letter test through the consumer). Mutants A39–A44 were
added. **Mutation run: 44/44 killed.**

Counts after: 696 passed, 0 failed, 18 skipped (live on dev Postgres :5434 + Redis
:6379; the skips are the 16 S3 variants and 2 opt-in). The S3 variants ran on dev MinIO
in a throwaway bucket, which was created and then deleted: 32 passed, 2 opt-in
skipped. Fuzz at `FUZZ_ITERATIONS=1000` on seeds 7 and 99: 23 passed each.

Deploy notes:
* A tenant-scoped audit event whose `tenant` is not a tenant name (a hyphen, a dot,
  a space, non-ASCII) is now dead-lettered to `fileengine:audit:dead` with a CRITICAL
  log, not written. Before, it was routed to the stripped schema name, possibly
  another tenant's. A case-variant tenant (`Acme`) now goes to `tenant_acme`, where
  before it was routed to a quoted `"tenant_Acme"`, a schema that does not exist. Before deploying, check that no publisher sends
  upper-case or hyphenated tenants. After deploying, watch the dead-letter stream.
* `GET /v1/audit?tenant=...` and the other tenant-parameter routes answer 400 for
  a non-name. The console and SPA send plain tenant ids. No env key changes.

## Found in the dev-stack integration run (2026-12-30)

- **The audit writer could not reconnect while the poller held the cursor
  table.**
  - Cause: `CursorStore.ensure_schema` ran `ALTER TABLE accountability_cursor
    ADD COLUMN IF NOT EXISTS ...` on every connect. That statement takes ACCESS
    EXCLUSIVE even when the column exists. The poller's `drain_all` holds the
    table for one transaction over every tenant, which takes minutes with
    thousands of dev tenants.
  - Effect: the new retry path reconnects after each failure, so the ALTER
    queued, hit the 10 s statement timeout, reconnected and queued again. About
    157k entries sat pending and none were written.
  - Fix: check `to_regclass` and `information_schema.columns` first, and run
    only the missing DDL. Measured with a held ROW EXCLUSIVE lock: the old code
    failed with LockNotAvailable after 2.0 s, the new code returned in 0.01 s.
  - Covered by `test_cursor_schema_lock.py` (6 unit tests plus 1 live test) and
    mutants **A45** and **A46** (both killed).
- **Open:** `drain_all` runs every tenant in ONE transaction, holding locks on
  `accountability_cursor` and `audit_log_global` for the whole pass. Harmless
  with 5 production tenants, but slow on the dev DB. Committing per tenant
  would shorten the lock window.
- **Dead-lettered by design:** 2,878 backlog entries from 2026-08-27 (denied
  `accountability_read` events with `scope=tenant` and `tenant="*global*"`) now
  go to `fileengine:audit:dead` as "tenant is not a tenant name". Before this
  change they would have targeted the nonexistent schema `tenant_global`, so
  none was ever stored. If they should be kept, the core would emit that event
  with `scope=global`.
