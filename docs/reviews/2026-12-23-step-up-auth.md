# Review, main (uncommitted), 2026-12-23

**Reviewed by**: Devin review subagent (fresh eyes; author model unknown, built in-session)
**Scope**: 21 files, uncommitted working tree on `main` (spec 0017 step up auth for sensitive reads)
**Verdict**: Approve with nits

## Summary

Step up authentication for SECRET/TOP_SECRET downloads is implemented faithfully to spec 0017: a `purpose` column on `mfa_challenges`, a hashed `step_up_grants` table, a confirm endpoint mirroring `mfa.verify`'s check order and lockout semantics, a gate placed after readability checks and before blob load on both content endpoints, and revocation hooks inside the existing `audit.transact` blocks. The audit discipline is excellent — challenge insert, `auth.step_up` issue row, and download denial commit atomically, and no token material reaches audit details. Test coverage is genuinely strong (16 new tests, all ACs exercised; the Alembic round-trip test passes on SQLite). No blockers or majors; the findings are minor robustness and noise concerns plus nits.

## Minor

### 🟡 Step up challenge/grant uniqueness is not enforced under concurrency, `app/services/mfa.py:56` and `app/services/step_up.py:169`
**Problem**: `create_challenge` deletes prior unconsumed same-purpose challenges then inserts, and `confirm` re-fetches the challenge inside `audit.transact` without re-checking `consumed_at`/`expires_at`. Under Postgres read-committed, two concurrent gated downloads can each delete-then-insert and leave two live `step_up` challenges (the spec invariant "at most one unconsumed step up challenge per user" and "newest wins" only holds sequentially); likewise two concurrent confirms with different in-window TOTP codes can both mint grants.
**Why it matters**: Low impact — extra valid challenge tokens and duplicate grants for the same user — but it deviates from a stated spec invariant, and the same race already exists for login challenges, so this is a pre-existing pattern being extended rather than a new class of bug.
**Suggested fix**: If the invariant matters, enforce it with a partial unique index on `(user_id, purpose) WHERE consumed_at IS NULL` (needs care: consumed rows accumulate) or a `SELECT ... FOR UPDATE` on the user row inside the transact; at minimum, re-check challenge usability on `fresh_challenge` inside `attempt` before consuming. Otherwise document the accepted race in the spec consequences.

### 🟡 Routine step-up prompts now emit `denied_access` alerts, `app/services/step_up.py:79` + `app/services/alerts.py:90`
**Problem**: Every gated download attempt without a valid grant appends a `document.download`/`document.version_download` row with `outcome="denied"`, which the unchanged alert classifier maps to `denied_access`. So an officer's first sensitive download per grant window produces a denied-access alert even though nothing was actually denied access — it is an expected auth step.
**Why it matters**: The alert feed will accumulate `denied_access` alerts from normal step-up flows, diluting the signal for genuine denials. They share the per-actor hourly cap (20/hr) with real denials, so sustained sensitive downloading (~12 challenges/hour at the 5-minute TTL) eats most of the budget. Bounded, but this is a behavioral side effect spec 0017's "alert classification is unchanged" note does not appear to have accounted for.
**Suggested fix**: Either have the classifier skip `details.reason == "step_up_required"` denials, or record the gate denial under a distinct reason the classifier can exempt; alternatively confirm with the spec owner that challenge prompts alerting as `denied_access` is intended and note it in Consequences.

## Nits

- ⚪ `app/services/step_up.py:57`, `deny_with_challenge`'s `doc_id` parameter has no type annotation (`uuid.UUID`).
- ⚪ `app/services/step_up.py:128`, the `deny` helper's `status_hint` parameter actually selects the outcome (`"locked"` vs `"invalid"`); a name like `outcome_hint` would read better.
- ⚪ `app/services/mfa.py:311`, the function-local `from app.services import step_up` inside `reset_mfa` is needed to avoid a circular import (step_up imports mfa at module top) but has no comment saying so; a one-line `# local import: step_up imports this module` would save the next reader a puzzle.
- ⚪ `app/services/step_up.py:79`, the step-up denial audit details omit `via_share`/`share_id` that the corresponding allowed rows include via `_share_audit_details`; a share-admitted user denied at the gate loses that forensic context. Spec does not require it.
- ⚪ `tests/test_alerts.py:~150`, `test_non_top_secret_download_raises_no_alert` now asserts `["denied_access"]` exists — the name contradicts the assertion; rename to reflect that it verifies no `sensitive_read` alert.
- ⚪ `tests/test_models.py:600`, the index-shape test's `expected` map was not extended with `step_up_grants` indexes; the Alembic round-trip covers the migration itself, so this is optional.
- ⚪ `app/services/step_up.py:154`, the `user_unavailable` branch is unreachable through the API (`sessions.validate` rejects inactive users and the enrollment gate blocks `totp_enabled_at IS NULL` before the handler runs). Harmless defense-in-depth and spec-mandated; just noting it is effectively dead code on this path.

## Strengths

- Purpose isolation is implemented and tested in both directions: `create_challenge` scopes cleanup by purpose, `verify_challenge` and `confirm` each filter on their own purpose, and `test_challenge_purposes_do_not_delete_each_other` proves neither flow evicts the other's pending challenge — a subtle correctness point handled well.
- The AC-2 dual-audit + challenge insert commits in a single `audit.transact`, matching the project's audit-in-transaction invariant exactly; `deny_with_challenge` correctly never touches the integrity check or blob load.
- Token hygiene is clean: only SHA-256 hashes stored for both challenge and grant tokens, TOTP replay protection is genuinely shared via `totp_last_counter`, and `test_audit_details_never_contain_tokens` verifies no secret material leaks into audit details.
- Revocation hooks (`set_active` disable, `reset_password`, `reset_mfa`) all run inside their existing `audit.transact` attempt functions, so AC-11's atomicity requirement is met without restructuring.
- The test suite is unusually thorough for the AC list — grant state taxonomy (`absent`/`invalid`/`expired`), newest-challenge-wins, 5-attempt consumption, shared lockout 429 with `retry_after_seconds`, TOTP replay, purpose cross-use, share-admitted gating, enrollment-gate audit action, and schema shape are all covered; `uv run pytest tests/test_step_up.py` → 16 passed, `test_migration_upgrade_downgrade_round_trip` passes, `ruff check` clean.

## Test coverage

Configured signal; coverage is strong. All fourteen ACs have at least one dedicated test. Gaps worth noting (none blocking): no test for the concurrency races above; no test overriding `STEP_UP_TTL_SECONDS`/`MFA_CHALLENGE_TTL_SECONDS` to prove `expires_in` tracks live settings (AC-9 is only checked against defaults); the `user_unavailable` confirm reason is untested and effectively unreachable; Postgres behavior of the migration is untested (consistent with project norm — the SQLite round-trip in `test_models.py` does exercise upgrade/downgrade/re-upgrade and passes).
