# 0017. Step up authentication for sensitive document downloads

**Date**: 2026-12-23
**Status**: Accepted

## Summary

Downloading a Secret or Top Secret document now demands a fresh authenticator code on top of the normal login. The first attempt without proof returns a challenge instead of file bytes; the client confirms the code once and gets a short lived grant token (valid 5 minutes by default) that unlocks sensitive downloads until it expires. Lower classifications, metadata reads, and search stay single factor. Every prompt, success, failure, and blocked download attempt lands in the audit log, and failed codes share the existing account lockout.

## Requirements

**User stories**:
- As an officer, I want downloading Secret or Top Secret content to ask for a fresh authenticator code so that a stolen session alone cannot lift the most sensitive bytes.
- As an officer, I want one step up to cover my sensitive downloads for a few minutes so that I am not re prompted for every file.
- As an administrator, I want every step up prompt, success, failure, and blocked attempt audited so that sensitive read access is provable.
- As the system, I want failed step up codes to count toward the shared account lockout so that guessing stays bounded exactly like login.

**Acceptance criteria** (the contract, each criterion is IDed and independently checkable):
- **AC-1**: A new Alembic migration adds `mfa_challenges.purpose` (string, not null, server default `login`, with a `CHECK (purpose IN ('login', 'step_up'))` constraint) and a `step_up_grants` table (`id` uuid pk, `user_id` FK `users.id` on delete cascade indexed, `token_hash` string 64 unique, `created_at`, `expires_at` timestamptz indexed); upgrade and downgrade run cleanly on SQLite and Postgres, and existing challenge rows read as `purpose = 'login'`.
- **AC-2**: `GET /v1/documents/{doc_id}/content` and `GET /v1/documents/{doc_id}/versions/{version_number}/content`, after the existing `_readable_document` checks pass unchanged (404 and clearance denials keep precedence and never mint a challenge), when the classification of the version whose bytes are served is SECRET (4) or TOP_SECRET (5): first validate the `X-Step-Up-Grant` header; a valid grant lets the request proceed normally. With no valid grant, respond 403 with `detail` `{"reason": "step_up_required", "challenge_token": <token>, "expires_in": <seconds>}`, create one `mfa_challenges` row with `purpose = "step_up"` (deleting the caller's prior unconsumed `step_up` challenges only, so the newest challenge wins and earlier tokens die), append an `auth.step_up` allowed audit row with `details.stage = "issue"`, and append a `document.download` or `document.version_download` denied audit row with `details.reason = "step_up_required"` and a `grant` detail of `absent`, `invalid`, or `expired`; both audit rows commit in a single `audit.transact` with the challenge insert, the integrity check and blob load never run, and no bytes are returned. The challenge token stays valid for confirm retries until consumed, expired, or capped at 5 attempts.
- **AC-3**: Downloads whose served version classification is UNCLASSIFIED through CONFIDENTIAL (1 to 3) never consult the grant, never mint a challenge, and behave byte for byte as today; a grant header on such a request is ignored.
- **AC-4**: `POST /v1/auth/step-up/confirm` requires an authenticated session, carries the auth rate limit, and accepts `{challenge_token, code}`. A valid unused `step_up` challenge plus a valid TOTP code returns 200 `{"grant_token": <token>, "expires_in": <seconds>}`, sets no cookie, consumes the challenge (`consumed_at`), advances `users.totp_last_counter`, calls `lockout.record_success`, inserts a `step_up_grants` row storing only the SHA-256 token hash, and appends `auth.step_up` allowed with `details.stage = "confirm"`.
- **AC-5**: Confirm failures mirror `mfa.verify`, in the same check order (challenge lookup, then user availability, then lockout, then code): unknown, wrong purpose, cross user (a challenge whose `user_id` is not the caller), expired, or consumed challenge tokens return 401 audited denied under `auth.step_up` with `details.stage = "confirm"` and reasons `challenge_invalid`, `expired_challenge`, or `challenge_consumed`; a wrong code returns 401 audited denied `invalid_code`, increments `mfa_challenges.attempts`, and a challenge reaching 5 attempts is consumed; an inactive or unenrolled user returns 401 audited denied `user_unavailable`; a locked account returns 429 `{"reason": "locked", "retry_after_seconds": <int>}` audited denied `locked`, and every wrong code calls `lockout.record_failure` so the shared 5 attempts / 15 minutes lockout applies.
- **AC-6**: TOTP replay protection is shared: step up confirm uses the same `totp.verify_code` against `users.totp_last_counter`, so a code already consumed by login, enrollment, or an earlier step up cannot be reused inside its validity window.
- **AC-7**: The grant is presented as the `X-Step-Up-Grant` header on either content endpoint. A grant is valid when its `token_hash` matches, `user_id` equals the caller, and `expires_at` is strictly in the future (`expires_at > now`); a valid grant short circuits the gate, lets the download proceed, and is audited allowed exactly as today. The grant is reusable for any number of sensitive downloads by that user until expiry and is never consumed on use.
- **AC-8**: An absent, malformed, expired, or another user's grant on a sensitive download is treated as no grant: any header value that does not resolve to a valid grant row for the caller counts as `invalid` (no format pre validation), the caller gets the AC-2 403 challenge flow with a freshly minted challenge, and the download denial's `grant` detail records `invalid` or `expired` (or `absent` when no header was sent); presenting another user's grant records `invalid`.
- **AC-9**: Grant lifetime comes from new setting `STEP_UP_TTL_SECONDS` (default 300); challenge lifetime reuses `MFA_CHALLENGE_TTL_SECONDS`; both `expires_in` response values equal the live setting.
- **AC-10**: Purpose isolation: `mfa.create_challenge` accepts a purpose and its prior challenge cleanup deletes only same purpose rows; `verify_challenge` (`/v1/auth/mfa/verify`) selects only `purpose = "login"` challenges and step up confirm selects only `purpose = "step_up"`, so a pending login token cannot mint a grant and a step up token cannot mint a session; cross use returns the AC-5 audited 401.
- **AC-11**: Account security events revoke step up state inside the same `audit.transact` attempt as the event itself: the disable branch of `users.set_active`, `users.reset_password`, and `mfa.reset_mfa` each delete the target's `step_up_grants` rows and unconsumed `step_up` challenges; afterwards sensitive downloads re challenge and outstanding step up challenge tokens fail confirm with 401.
- **AC-12**: The gate applies after share admission: a document above the caller's clearance reached through an active `document_shares` row still requires step up for SECRET and TOP_SECRET content; share admitted reads at or below CONFIDENTIAL are unaffected.
- **AC-13**: `POST /v1/auth/step-up/confirm` is added to `GATE_ACTIONS` mapped to `auth.step_up` so the MFA enrollment gate denial audits under the right action; authenticated but unenrolled callers hit the standard enrollment gate, and anonymous callers get 401.
- **AC-14**: New audit action `auth.step_up` carries `details.stage` of `issue` or `confirm` on every row plus `reason` on denials; no plaintext challenge token, grant token, or TOTP code ever appears in audit `details` or logs, matching the spec 0004 token hygiene rule.

## Decision

**Chosen option**: Option 2: Short lived grant token after a single TOTP confirm.

One fresh authenticator code redeems a pending challenge for a per user grant token stored as a SHA-256 hash; both sensitive download endpoints accept the grant via the `X-Step-Up-Grant` header until it expires.

**Implementation skills**: `auth-implementation-patterns` (`wispbit-ai/skills`, `.agents/skills/auth-implementation-patterns/`) · `totp` (`bytesagain/ai-skills`, `.agents/skills/totp/`) · `fastapi` (`fastapi/fastapi`, `.agents/skills/fastapi/`) · `alembic` (`TerminalSkills/skills`, `.agents/skills/alembic/`) · `sqlalchemy` (`TerminalSkills/skills`, `.agents/skills/sqlalchemy/`)

## Feature design

**Data model sketch**:
- `mfa_challenges` gains `purpose` (`String`, not null, server default `"login"`, values `login` | `step_up`). Existing columns unchanged: `id`, `user_id` FK cascade, `token_hash` unique, `created_at`, `expires_at`, `attempts`, `consumed_at`.
- New `step_up_grants`: `id` uuid pk, `user_id` FK `users.id` on delete cascade indexed, `token_hash` `String(64)` unique, `created_at`, `expires_at` `DateTime(timezone=True)` indexed. No plaintext tokens stored anywhere.
- Grants carry no document binding: one grant covers every SECRET and TOP_SECRET download for that user until expiry (per user scope decision).

**State transitions** (if applicable):
- Step up challenge: `pending` → `consumed` on success or 5th failed attempt; `expired` by `expires_at`; superseded when a new step up challenge is issued (prior unconsumed `step_up` rows deleted, login challenges untouched).
- Grant: `active` from issue until `expires_at`; ends early only by revocation (disable, password reset, MFA reset), never by use.

**API surface**:
| Endpoint | Method | Key inputs | Key outputs | Auth | Key errors |
|---|---|---|---|---|---|
| /v1/documents/{doc_id}/content | GET | `X-Step-Up-Grant` header (opt) | file bytes or 403 challenge | officer, MFA enrolled | 403 `step_up_required` + challenge, existing 404/403 |
| /v1/documents/{doc_id}/versions/{version_number}/content | GET | `X-Step-Up-Grant` header (opt), version_number path | file bytes or 403 challenge | officer, MFA enrolled | 403 `step_up_required` + challenge, existing 404/403 |
| /v1/auth/step-up/confirm | POST | `{challenge_token: str, code: str}` | `{grant_token, expires_in}` | authenticated session, auth rate limit | 401 invalid/expired/consumed, 429 locked |

**Value sourcing** (every value each action produces, computes, or displays names where it comes from; a required value with no named source is an undecided input, resolve it before this spec is done, do NOT leave the build to invent it):
| Action | Value produced / displayed | Source |
|---|---|---|
| gated download | `challenge_token` | `secrets.token_urlsafe(32)` minted by `mfa.create_challenge(purpose="step_up")`; only SHA-256 stored |
| gated download | `expires_in` | `settings.mfa_challenge_ttl_seconds` (reused challenge TTL) |
| gated download | `grant` detail (`absent`/`invalid`/`expired`) | derived from `X-Step-Up-Grant` header lookup result: no header → `absent`; lookup miss or wrong user → `invalid`; expired row → `expired` |
| gated download | step up gate decision (content endpoint) | `int(doc.current_version.classification) >= ClassificationLevel.SECRET` |
| gated download | step up gate decision (version endpoint) | `int(version.classification) >= ClassificationLevel.SECRET` where `version` is the `_fetch_version(doc_id, version_number)` row whose bytes are served |
| step up confirm | `grant_token` | `secrets.token_urlsafe(32)`; only SHA-256 stored in `step_up_grants.token_hash` |
| step up confirm | `expires_in` | `settings.step_up_ttl_seconds` (new, default 300) |
| step up confirm | code validity | `totp.verify_code(secret, code, user.totp_last_counter)` with `TOTP_SKEW_STEPS`, secret opened from `users.totp_secret_encrypted` |
| grant validation | validity | `step_up_grants` row where `token_hash` matches header token, `user_id == actor.id`, `expires_at > now` |
| audit `auth.step_up` | actor snapshot, stage, reason | `audit.actor_kwargs(user)`; `details.stage` is `issue` or `confirm` on every row; denials add `reason` per AC-5 |
| revocation | deleted grants and challenges | `step_up_grants.user_id` and `mfa_challenges.user_id + purpose='step_up'` + `consumed_at IS NULL` for disable, password reset, MFA reset |

**Key invariants**:
- Step up is additive, never a substitute: `_readable_document` (and the per version clearance check in `read_version_content`) still runs first; a caller who cannot read the document gets the existing 404/403 and never sees a challenge.
- The gate runs after all readability checks and before the integrity check and `blob_store.load`; a step up denial never decrypts or loads bytes.
- The gate keys on the classification of the version whose bytes are served, so a CONFIDENTIAL historical version of a document whose current version is SECRET downloads without step up, and vice versa.
- Purpose isolation holds in both directions: login challenges and step up challenges share the table but can never be exchanged across flows.
- At most one unconsumed step up challenge exists per user at a time; issuing a new one deletes the prior, so concurrent gated downloads race safely (the newest token wins, earlier tokens confirm as `challenge_invalid`, and the client simply retries).
- Confirm check order mirrors `verify_challenge`: challenge lookup by hash and purpose, caller ownership, user availability (`is_active`, `totp_enabled_at`), lockout, then TOTP code.
- Grant validation re-checks `user_id` ownership on every request; grants are not bearer tokens across users.
- All token material (challenge, grant, TOTP code) appears only in request/response bodies and headers, never in audit `details` or logs.

**Security model**:
- Callers are `user` role officers with completed MFA enrollment (existing dependency chain). `admin` and `auditor` cannot reach document content endpoints and are unaffected.
- Step up raises the bar for SECRET and TOP_SECRET bytes to fresh possession of the second factor within the grant window; it does not change who may read what.
- A grant token plus a live session is a bearer pair: theft of both allows sensitive downloads until grant expiry or the next account security event. The 5 minute default TTL and revocation hooks bound this; it is the accepted residual risk of a reusable grant.
- Failed codes share `services/lockout.py` state with login, verify, and enroll confirm, so the 5 attempts / 15 minutes lockout is global per account.
- Classified data handling is unchanged; no new compliance scope, but the audit trail for sensitive reads becomes strictly stronger.

**Configuration required**:
- `STEP_UP_TTL_SECONDS`: grant lifetime in seconds (default 300, `gt=0`), independent of `MFA_CHALLENGE_TTL_SECONDS`.

**Critical test scenarios** (each maps to an acceptance criterion in ## Requirements):
- Happy path: enrolled officer downloads a SECRET document → 403 challenge → confirm with valid code → retry with `X-Step-Up-Grant` → bytes; second sensitive download within TTL succeeds without a new code, verifies **AC-2**, **AC-4**, **AC-7**, **AC-9**
- Failure case: wrong codes against a step up challenge → 401 each, `attempts` increments, 5th consumes the challenge; locked account → 429 with `retry_after_seconds`; replayed TOTP code → 401, verifies **AC-5**, **AC-6**
- Auth/permission: share admitted SECRET download still challenges; CONFIDENTIAL download never challenges even with a bogus grant header; admin/auditor/anonymous unchanged, verifies **AC-3**, **AC-12**, **AC-13**
- Isolation and revocation: login pending token fails step up confirm and step up token fails `/mfa/verify`; disable, password reset, and MFA reset each kill grants and pending step up challenges, verifies **AC-10**, **AC-11**

## Build plan

1. Add the Alembic migration (`mfa_challenges.purpose` column with server default `login`, new `step_up_grants` table) and the `StepUpGrant` model exported from `app/models`, satisfies **AC-1**
2. Extend `services/mfa.py`: `create_challenge` takes `purpose` (default `login`) and scopes its unconsumed cleanup to that purpose; `verify_challenge` selects only `purpose = "login"` rows, satisfies **AC-10**
3. Add `app/services/step_up.py` with `issue_challenge` (wraps `mfa.create_challenge(purpose="step_up")`), `confirm` (challenge lookup by hash + purpose, usability and lockout checks mirroring `verify_challenge`, TOTP verify, consume, grant insert, `auth.step_up` audit), `validate_grant`, and `revoke_for_user`; add `step_up_ttl_seconds` to `core/config.py`, satisfies **AC-4**, **AC-5**, **AC-6**, **AC-7**, **AC-9**, **AC-11**
4. Add `StepUpConfirmRequest`/`StepUpGrantResponse` schemas and `POST /v1/auth/step-up/confirm` in `api/auth.py` with the auth limiter, `CurrentAuth`, and the `GATE_ACTIONS` entry mapping to `auth.step_up`, satisfies **AC-4**, **AC-5**, **AC-13**
5. Gate `services/documents.py` `read_content` and `read_version_content`: after readability checks, when the served version classification is SECRET or above, validate `X-Step-Up-Grant` or run the AC-2 challenge plus dual audit denial; thread the header through `api/documents.py`, satisfies **AC-2**, **AC-3**, **AC-7**, **AC-8**, **AC-12**
6. Call `step_up.revoke_for_user` inside the existing transactions in `users.set_active` (disable branch), `users.reset_password`, and `mfa.reset_mfa`, satisfies **AC-11**
7. Extend the test suite for the migration shape, challenge/confirm/grant flows, lockout and replay, purpose isolation, grant reuse and expiry, revocation hooks, share admitted gating, audit rows, and role denials, satisfies **AC-1** through **AC-14**

## Consequences

**Positive**:
- SECRET and TOP SECRET bytes now require fresh second factor proof within a short window, closing the gap where a hijacked session could download the most sensitive content indefinitely.
- The design reuses proven plumbing end to end: `mfa_challenges` rows, `totp.verify_code` replay protection, `lockout`, opaque SHA-256 token storage, and the `audit.transact` pattern, so the new code paths are small and auditable.
- Grant TTL is independently tunable via `STEP_UP_TTL_SECONDS` without touching login challenge behavior.

**Negative / tradeoffs**:
- Sensitive downloads cost one extra round trip per grant window; clients must implement the 403 challenge, confirm, retry dance (the React frontend is deferred scope, so API consumers feel this first).
- `mfa_challenges` now serves two flows; the `purpose` column and its filters must be respected everywhere the table is queried or deleted, a real drift risk the tests in task 7 pin down.
- Per user grants mean one step up covers all sensitive docs for 5 minutes; tighter per document scoping was deliberately traded away for usability.

**Neutral**:
- Additive migration only: one new column with a server default and one new table; existing rows and login MFA behavior are untouched.
- `GET /v1/documents/{id}` metadata, version listings, search, vault browse, and all non content endpoints are unchanged; only the two byte returning routes gain the gate.
- Alert classification is unchanged; `auth.step_up` denials do not currently feed the alert feed beyond the shared lockout signal.

## Follow-up

- [ ] `/sync` should reconcile `AGENTS.md` and `app/AGENTS.md` after build: document the step up challenge/confirm/grant flow, the `X-Step-Up-Grant` header, `auth.step_up` audit action, `STEP_UP_TTL_SECONDS`, and the still owed vault browse notes from spec 0016.
- [ ] `step_up_grants` has no cleanup job in this spec; expired rows are inert but accumulate. Consider a purge in the existing maintenance loop (`services/maintenance.py`) once volume justifies it.
- [ ] Consider whether repeated `auth.step_up` denials should feed the alert classifier in `services/alerts.py`; today they audit and lock out but raise no alert.
- [ ] When the frontend lands, it needs a shared download helper that performs challenge, confirm, and retry transparently for SECRET and TOP SECRET files.

## Rationale

Reasoning and options considered: see [rationale.md](rationale.md).
