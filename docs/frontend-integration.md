# Frontend Integration Guide

How to call the Classified Document Access Control API from a frontend (React or any SPA).
This document covers auth/session flow, every endpoint, request/response shapes, error
handling, and the security behaviors the UI must account for.

## Contents

- [Base URL and environment](#base-url-and-environment)
- [Authentication and sessions](#authentication-and-sessions)
- [The MFA enrollment gate](#the-mfa-enrollment-gate)
- [Roles and clearance](#roles-and-clearance)
- [API reference](#api-reference)
  - [Health](#health)
  - [Auth](#auth)
  - [Users](#users)
  - [Documents](#documents)
  - [Shares](#shares)
  - [Folders](#folders-officer-role)
  - [Audit](#audit)
  - [Alerts](#alerts)
- [Error handling](#error-handling)
- [Rate limits](#rate-limits)
- [Important notes and gotchas](#important-notes-and-gotchas)

## Base URL and environment

- Dev server: `uv run uvicorn app.main:app --reload` → `http://localhost:8000`
- All REST routes live under `/v1`, except health at `/healthz` and `/readyz`.
- CORS: the backend only allows origins listed in `CORS_ORIGINS` (comma separated env var).
  If your dev frontend runs on another port (e.g. `http://localhost:5173`), add it there.
  Credentials (cookies) are allowed: `allow_credentials=True`.
- Interactive docs (`/docs`, `/openapi.json`) are only exposed when `ENV=dev`. They are
  disabled in production.

```bash
# .env example for local frontend work
CORS_ORIGINS=http://localhost:5173,http://localhost:3000
ENV=dev
```

## Authentication and sessions

The API uses **opaque server-side sessions**, not JWTs. The session token is a random
`secrets.token_urlsafe(32)` value; the server stores only its SHA-256 hash.

### Two ways to send the token

1. **Cookie (preferred for a browser SPA):** the backend sets an `HttpOnly` cookie named
   `session` on login. Flags: `Path=/`, `SameSite=Lax`, `Secure` only when `ENV=prod`,
   no `Max-Age`/`Expires` (browser-session cookie).
   - Because it is `HttpOnly`, JavaScript cannot read it — do not try to store it in
     `localStorage`. Just call `fetch`/`axios` with `credentials: 'include'` /
     `withCredentials: true`.
2. **`Authorization: Bearer <token>`:** the token is also returned implicitly? No — the
   login response does **not** include the token in the body. The cookie is the only way
   the browser learns it. Bearer auth exists for non-browser clients; if you need it from
   the SPA you would have to read the cookie, which you cannot (HttpOnly). So: use the
   cookie.

```ts
// Every API call from the SPA must send credentials
fetch(`${API}/v1/documents`, { credentials: 'include' })
// or axios: axios.create({ baseURL: API, withCredentials: true })
```

### Session lifetime

- Idle expiry: `SESSION_TTL_SECONDS` (default **8 hours**), sliding — every request renews
  it (throttled to one DB write per minute per session).
- Absolute cap: **24 hours** from session creation regardless of activity.
- Sessions can be revoked server-side at any time (logout, admin revoke, password/MFA
  reset). When that happens the next request returns `401`.

### Login flow

`POST /v1/auth/login` — body `{ "username": string, "password": string }`.

Two possible 200 responses:

**A) No MFA enrolled → `UserProfile` directly** (session cookie already set):

```json
{
  "id": "uuid",
  "username": "demo-officer-low",
  "email": "...",
  "display_name": "Demo Officer Low",
  "role": "user",
  "clearance": 3,
  "is_active": true,
  "mfa_enrolled": false,
  "created_at": "2026-01-01T00:00:00Z"
}
```

**B) MFA enrolled → `MfaRequiredResponse`:**

```json
{ "mfa_required": true, "pending_token": "...", "expires_in": 300 }
```

Then call `POST /v1/auth/mfa/verify` with `{ "pending_token": "...", "code": "123456" }`.
On success it returns `UserProfile` and sets the session cookie.

Key fields to branch on:

- `mfa_enrolled: false` → after login, the user is authenticated but **every protected
  route will 403 until they enroll TOTP** (see next section). Route them to the MFA
  enrollment screen immediately.
- `clearance` is an integer 1–5 (see Roles and clearance). `role` is
  `"admin" | "user" | "auditor"`.

### MFA enrollment (required before doing anything else)

For a logged-in user without TOTP:

1. `POST /v1/auth/mfa/enroll/start` → `{ "secret": "...", "otpauth_uri": "otpauth://...",
   "qr_svg": "<svg ...>...</svg>" }`. Render `qr_svg` as-is (it is raw SVG markup) or show
   the `secret` for manual entry. `otpauth_uri` can be turned into a QR with any library.
2. `POST /v1/auth/mfa/enroll/confirm` — body `{ "code": "123456" }` → returns
   `UserProfile` with `mfa_enrolled: true`.
3. From then on, future logins return `mfa_required: true`.

TOTP codes are 6 digits; the server accepts one step of clock skew
(`TOTP_SKEW_STEPS=1`). Enroll/confirm share the account lockout counter with login.

### Logout

`POST /v1/auth/logout` → `204`, clears the cookie server-side. Always call this on UI
logout; also clear local auth state and redirect to login.

### Current user

`GET /v1/auth/me` → `UserProfile`. Use this on app bootstrap to restore session state.
Note: the user row is re-read **every request** server-side, so role/clearance/disable
changes take effect immediately — re-fetch `me` periodically or after relevant actions.

## The MFA enrollment gate

This is the most important frontend behavior:

> A user whose `totp_enabled_at` is null can only call the exempt paths:
> `/v1/auth/mfa/enroll/start`, `/v1/auth/mfa/enroll/confirm`, `/v1/auth/me`,
> `/v1/auth/logout`. **Every other authenticated route returns `403` with detail
> `"mfa enrollment required"`.**

So after login (or on app load via `/me`), check `mfa_enrolled`. If `false`, render the
enrollment flow and do not call any other API. This also means an admin cannot use the
admin UI until they enroll — enrollment is not role-gated.

## Roles and clearance

- `role`:
  - `user` (officer): full document access subject to clearance and ownership.
  - `admin`: user administration + alerts. **Cannot touch documents at all** — document
    routes return `403 "forbidden"`.
  - `auditor`: audit log browsing/export/verify + alerts. **Cannot touch documents or
    users.**
- `clearance` (integer, Bell–LaPadula):
  - `1` UNCLASSIFIED, `2` RESTRICTED, `3` CONFIDENTIAL, `4` SECRET, `5` TOP_SECRET.
  - Read allowed when `user.clearance >= document.classification`.
  - Writes (upload, new version) are pinned to the writer's own clearance — a user cannot
    create or edit a document above their clearance, and cannot edit a document whose
    current version is above it.
  - An active **share** lifts the read clearance check for the grantee (they see all
    versions of that document). It does not grant write access.
- Hide or disable UI by role/clearance, but treat the backend as authoritative: always
  handle `403` regardless of what the UI predicted.

## API reference

All examples assume `BASE = http://localhost:8000`, `credentials: 'include'`,
`Content-Type: application/json` unless noted.

### Health

| Method | Path | Auth | Response |
|---|---|---|---|
| GET | `/healthz` | none | `{"status":"ok"}` |
| GET | `/readyz` | none | `{"status":"ok"}` or `503 {"detail":"database unavailable"}` |

Use `/readyz` for a "backend reachable + DB up" splash check.

### Auth

| Method | Path | Body | Notes |
|---|---|---|---|
| POST | `/v1/auth/login` | `{username, password}` | 200 `UserProfile` or `MfaRequiredResponse`; sets cookie |
| POST | `/v1/auth/mfa/verify` | `{pending_token, code}` | 200 `UserProfile` + cookie; 401 invalid; 429 locked |
| POST | `/v1/auth/mfa/enroll/start` | — | auth required; 403 if already enrolled |
| POST | `/v1/auth/mfa/enroll/confirm` | `{code}` | auth required; 401 invalid code; 429 locked |
| POST | `/v1/auth/logout` | — | 204, revokes session |
| GET | `/v1/auth/me` | — | `UserProfile` |

`UserProfile`:

```json
{
  "id": "...", "username": "...", "email": "...", "display_name": "..." | null,
  "role": "user", "clearance": 3, "is_active": true, "mfa_enrolled": true,
  "created_at": "..."
}
```

### Users (admin only, except lookup)

| Method | Path | Body / Query | Response |
|---|---|---|---|
| POST | `/v1/users` | `UserAdminCreate` | 201 `UserProfile` |
| GET | `/v1/users` | — | `{"users": [UserProfile...]}` |
| GET | `/v1/users/lookup?username=<prefix>&limit=<1-20>` | — | `{"users":[{"id","username"}]}` — used by the share picker; available to `user` role |
| PATCH | `/v1/users/{user_id}` | `{"role"?: "admin"\|"user"\|"auditor", "clearance"?: 1-5}` | `UserProfile`; at least one field required, explicit `null` rejected |
| POST | `/v1/users/{user_id}/disable` | — | 204 |
| POST | `/v1/users/{user_id}/enable` | — | 204 |
| POST | `/v1/users/{user_id}/sessions/revoke` | — | 204 — kills all sessions for that user |
| POST | `/v1/users/{user_id}/reset-password` | `{"new_password": "..."}` (≥12 chars) | 204 |
| POST | `/v1/users/{user_id}/mfa/reset` | — | 204 — clears TOTP, revokes sessions, deletes challenges |

`UserAdminCreate` body:

```json
{
  "username": "jdoe",            // 3-64 chars, [A-Za-z0-9_.-]
  "email": "jdoe@example.com",   // must contain @
  "password": "...",             // 12-256 chars
  "role": "user",                // "user" or "auditor" — "admin" is rejected (422)
  "clearance": 3,                // optional, default 1
  "display_name": "Jane Doe"     // optional
}
```

Notes:

- Creating an admin through the API is impossible (`422`); admins come from the CLI
  `python -m app create-admin`.
- `PATCH` with `role: "admin"` on yourself is allowed; demoting yourself away from admin
  returns `409 {"reason":"self_demotion"}`.
- Disabling then re-enabling a user **revives their unexpired sessions** — if the disable
  was for compromise, call `sessions/revoke` (or `mfa/reset`) too.
- `409 {"detail":{"reason": "already_disabled"|"already_enabled"|...}}` for no-op state
  changes.

### Documents (role `user` only)

Classification appears on `DocumentMeta.classification` as an integer.

| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/v1/documents` | `multipart/form-data`: `file`, `title` (required, ≤300), `description` (optional, ≤2000), `folder_id` (optional uuid) | 201 `DocumentMeta` |
| GET | `/v1/documents` | query `folder_id=<uuid>` or `folder_id=none` (unfiled) | `{"documents": [DocumentMeta...]}` — own docs only, newest first |
| GET | `/v1/documents/search?q=<text>&limit=<1-200>&offset=<>=0` | — | `{"documents":[...], "total": n, "limit": n, "offset": n}` |
| GET | `/v1/documents/{id}` | — | `DocumentMeta` |
| PATCH | `/v1/documents/{id}` | `{"folder_id": "<uuid>" | null}` — field required; `null` unfiles | `DocumentMeta` |
| GET | `/v1/documents/{id}/content` | — | **raw file bytes**, `Content-Disposition: attachment; filename="..."`, `Content-Type` = stored mime |
| POST | `/v1/documents/{id}/versions` | `multipart/form-data`: `file`, optional `title`, `description` | 201 `DocumentMeta` |
| GET | `/v1/documents/{id}/versions` | — | `{"versions": [VersionMeta...]}` newest first, only versions ≤ your clearance (all versions if shared with you) |
| GET | `/v1/documents/{id}/versions/{n}/content` | — | raw bytes for that version |
| POST | `/v1/documents/{id}/versions/{n}/restore` | — | 201 `DocumentMeta` |
| DELETE | `/v1/documents/{id}` | — | 204 |
| GET | `/v1/documents/{id}/shares` | — | `{"shares": [ShareOut...]}` |
| POST | `/v1/documents/{id}/shares` | `{"user_id": "uuid"}` | 201 `ShareOut` (new) or 200 `ShareOut` (already shared) |
| DELETE | `/v1/documents/{id}/shares/{user_id}` | — | 204 |

`DocumentMeta`:

```json
{
  "id": "...", "title": "...", "description": "..." | null,
  "owner_id": "...", "folder_id": "..." | null, "classification": 3,
  "created_at": "...", "updated_at": "..."
}
```

`folder_id` is the document's folder, `null` when unfiled. It is only populated
for the document's owner: any other cleared reader (or share grantee) sees
`null`, because folder identity is private to the owner. Folder names are never
in document responses; resolve them via `GET /v1/folders`.

`VersionMeta`: `{version_number, classification, size_bytes, mime_type, created_by
(username string), created_at, is_current}`.

`ShareOut`: `{id, user_id, username, access_level, granted_by, created_at, revoked_at,
revoked_by}`.

Upload rules:

- `multipart/form-data` — do **not** send JSON. Field name for the file is `file`.
- Max size **25 MB** → `413 {"detail":"file too large"}`.
- Allowed MIME types (checked against the file's `Content-Type`): `application/pdf`,
  `image/png|jpeg|gif|webp`, `text/plain`, `text/markdown`, `text/csv`, and the OOXML
  types for `.docx`, `.xlsx`, `.pptx`. Anything else → `415 {"detail":"unsupported media
  type"}`. No executables, archives, `.doc`/`.xls`/`.ppt`, SVG, etc.
- New documents and versions inherit the uploader's clearance — there is no field to
  choose classification. Show the user's clearance in the upload UI so they know what
  label the document will get.
- Download endpoints return the decrypted bytes with an `attachment` disposition. In the
  browser, either `<a href>` / `window.open` (cookie is sent automatically for
  same-origin; for cross-origin use `fetch` → `blob()` → object URL) or trigger a download
  via an authenticated fetch. Do not `JSON.parse` the response.

Search:

- `q` is tokenized server-side; a query with no usable terms → `422 {"detail":"query has
  no terms"}`.
- Results are paginated with `limit`/`offset`; `total` is the full match count.
- Search covers extracted text of PDF/DOCX/XLSX/PPTX/TXT/MD/CSV/images have no text
  extraction — results may be metadata/title only for images.

### Shares (officer role)

- `GET /v1/shares/mine` → `{"documents": [{id, title, description, classification,
  owner (username), shared_at}]}` — documents others shared **with you**.
- Grant flow in the UI: pick a user via `GET /v1/users/lookup?username=...` (prefix
  search, max 20 results, rate limited), then `POST /v1/documents/{id}/shares` with their
  `user_id`.
- Only the document owner can list/grant/revoke shares. Access is read-only for the
  grantee; revocation takes effect immediately.

### Folders (officer role)

Personal, flat, owner-private folders for organizing documents. Each folder has its
own `classification` (1–5) that gates browsing its contents but never gates the
documents themselves: a document inside a high folder is still readable through the
normal document rules (clearance, ownership, shares).

| Method | Path | Body / query | Response |
|---|---|---|---|
| POST | `/v1/folders` | `{"name": str (≤200), "classification": 1-5}` | `FolderOut` |
| GET | `/v1/folders` | — | `{"folders": [FolderOut...]}` — own folders at every level, each with `document_count` of readable docs |
| GET | `/v1/folders/{id}` | — | `FolderOut` |
| PATCH | `/v1/folders/{id}` | `{"name"?, "classification"?}` — at least one required | `FolderOut` |
| DELETE | `/v1/folders/{id}` | — | 204; `409` while any document (at any classification) is filed inside |
| GET | `/v1/folders/{id}/documents` | `?limit=&offset=` | `{"documents": [DocumentMeta...], "total", "limit", "offset"}` |

`FolderOut`: `{id, name, classification, created_at, updated_at, document_count}` —
`document_count` is populated on the list endpoint and `null` elsewhere. Folder names
are unique per owner case-insensitively (`409` on duplicates). Non-owners and
nonexistent ids both return `404`, so folder existence is never revealed; a folder
classified above your clearance still appears in your own list (you see the shell)
but its contents endpoint returns `403`.

Filing a document uses `folder_id` on upload or `PATCH /v1/documents/{id}` (see the
Documents table). The target folder must be yours and at or below your clearance;
violations return audited `403`/`404`. Filing never creates a new document version.

### Audit (auditor only)

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/audit/entries` | Cursor pagination: `?cursor=<seq>&limit=<1-200>` → `{"entries":[AuditEntry...], "next_cursor": n\|null}`. Filters: `actor_username`, `action`, `outcome=allowed\|denied`, `target_type`, `target_id`, `occurred_after`, `occurred_before` (ISO datetimes, must be timezone-aware). |
| GET | `/v1/audit/export?format=csv\|json` | **Streaming file download** (CSV or JSONL), same filters. Header `X-Export-Truncated: true` when capped at `EXPORT_MAX_ROWS` (default 50 000). Filename `audit-export-<ts>.csv|.jsonl`. |
| POST | `/v1/audit/verify` | `{"valid": bool, "checked_count": n, "head_hash": str\|null, "bad_seq_numbers": [int]}` — verifies the hash chain. |

`AuditEntry`:

```json
{
  "seq": 1, "id": "...", "occurred_at": "...",
  "actor_id": "..." | null, "actor_username": "..." | null, "actor_role": "..." | null,
  "action": "document.read", "outcome": "allowed" | "denied",
  "target_type": "document" | null, "target_id": "..." | null,
  "details": { ... } | null,
  "prev_hash": "...", "hash": "..."
}
```

Every authenticated action — allowed **and denied** — produces an audit row. Audit views
are a good place to show users/admins "what happened", including their own denied
attempts. Note the audit feed itself is role-gated: `user` role gets `403` on all
`/v1/audit/*` and `/v1/users*` admin routes.

### Alerts (admin and auditor)

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/alerts` | `{"items":[AlertOut...], "next_cursor": n\|null}`. Filters: `state=open\|acknowledged`, `alert_type=denied_access\|sensitive_read\|privilege_change\|chain_tamper`, `actor_username`, `created_after`, `created_before`, `cursor`, `limit`. |
| POST | `/v1/alerts/{id}/acknowledge` | 200 `AlertOut`; `409` if already acknowledged, `403` if acknowledging your own alert. |

`AlertOut`: `{id, alert_type, state, actor_id, actor_username, summary (object),
audit_seq, acknowledged_by_id, acknowledged_by_username, acknowledged_at, created_at}`.

Alerts are generated automatically from suspicious audit events (denied access, reads of
high classification docs, privilege changes, chain tampering) — there is no "create
alert" endpoint. Poll `GET /v1/alerts?state=open` for a badge count.

## Error handling

FastAPI returns errors as `{"detail": ...}` where `detail` is a string **or** an object.
Always branch on `response.status`, not on parsing detail.

| Status | When | `detail` shape | UI action |
|---|---|---|---|
| 401 | No/invalid/expired/revoked session; bad login credentials; bad MFA code | `"authentication required"`, `"invalid session"`, `"invalid credentials"`, `"invalid code"` | Redirect to login (except on the login/MFA screens themselves — show inline error). |
| 403 | Wrong role; MFA enrollment required; BLP clearance denial; not document owner for edit/share ops | `"forbidden"`, `"mfa enrollment required"`, `"not found"` (policy denials on docs return 404 for "not found" cases) | If `"mfa enrollment required"` → enrollment screen. If role → hide/disable feature. If clearance → show "insufficient clearance". |
| 404 | Document/user/alert/version not found, or policy denial that must not leak existence | `"not found"`, `"user not found"`, `"alert not found"`, `"document has no version"` (500 actually) | Treat as "does not exist or no access" — the API deliberately conflates these. |
| 409 | Duplicate user; self-demotion; already enabled/disabled; version conflict; alert already acknowledged; version already current | string or `{"reason": "..."}` | Show specific message; offer retry for `version conflict`. |
| 413 | Upload > 25 MB | `"file too large"` | Client-side pre-check file size; show limit. |
| 415 | Disallowed MIME type | `"unsupported media type"` | Validate extension/MIME before upload; show allowlist. |
| 422 | Pydantic validation (bad body, missing field, out-of-range query param, admin role in create, explicit null in PATCH) | array of `{loc, msg, type}` (standard FastAPI) or a plain string for the two custom raises (`"query has no terms"`, `"occurred_after must not be later than occurred_before"`) | Map `loc` to form fields; surface `msg`. |
| 429 | Rate limit exceeded, or account/MFA challenge locked | rate limit: slowapi default body; lockout: `{"reason":"locked","retry_after_seconds": n}` | For lockout show countdown from `retry_after_seconds`; for rate limit back off and retry. |
| 500 | Server fault (audit chain fork, integrity check failed, etc.) | `"Internal Server Error"` or specific string like `"integrity check failed"` | Generic error toast; `integrity check failed` means stored blob hash mismatch — escalate, don't retry blindly. |
| 503 | `/readyz` DB down | `"database unavailable"` | Show offline banner. |

Lockout specifics:

- 5 failed attempts (login password, MFA code, or enroll-confirm code — shared counter per
  account) → locked for `LOGIN_LOCKOUT_SECONDS` (default **15 min**).
- Locked login → `429 {"detail":{"reason":"locked","retry_after_seconds":N}}`.
- Locked MFA verify → same shape. MFA challenge itself also caps at 5 code attempts and
  expires after `MFA_CHALLENGE_TTL_SECONDS` (default **300 s**) — on expiry or exhaustion
  the user must log in again.

A `401` on any authenticated call means "session gone" — clear auth state and redirect to
login. Do not retry in a loop.

## Rate limits

Enabled by default (`RATE_LIMIT_ENABLED=true`); disabled in tests. Limits are **per client
IP** except audit export/verify which are **per session** (token hash).

| Scope | Limit (default) |
|---|---|
| Global default | 100/min |
| `/v1/auth/*` (login, MFA) | 10/min |
| `/v1/audit/export`, `/v1/audit/verify` | 30/min |
| `/v1/documents/search` | 30/min |
| `/v1/users/lookup` | 30/min |

On exceed, slowapi returns `429`. For login/MFA endpoints this stacks with account
lockout — a UI that retries aggressively will lock users out. Debounce login submits and
treat `429` + `reason:"locked"` as a hard stop with a countdown.

## Important notes and gotchas

1. **Cookie-only auth for SPAs.** The session token is never in a response body and the
   cookie is `HttpOnly`. Every request needs `credentials: 'include'` /
   `withCredentials: true`. If the frontend is served from a different origin, it **must**
   be in `CORS_ORIGINS` or calls will fail at the browser before reaching the API.
2. **MFA gate first.** Always check `mfa_enrolled` from `/me` (or the login response)
   before rendering anything that calls protected routes; unenrolled users get `403` on
   everything except the four exempt auth paths.
3. **Denials are audited and visible.** Every denied attempt lands in the audit log and
   may raise an alert (`denied_access`, `sensitive_read`, `privilege_change`,
   `chain_tamper`). Don't build features that spam denied calls in a loop (e.g. polling a
   forbidden endpoint) — it will fill the audit feed and trigger alerts for the demo.
4. **404 vs 403 on documents.** For documents, "not found", "not owner" (edit/share), and
   "insufficient clearance" mostly surface as `403 "forbidden"` or `404 "not found"` — the
   API intentionally does not distinguish "doesn't exist" from "exists but you can't
   have it" in most cases. Do not build UI that probes for existence.
5. **Classification is not user-chosen.** Uploads/edits are stamped with the actor's
   clearance. A `SECRET`-clearance user cannot upload a document readable by `CONFIDENTIAL`
   users only — there's no way to lower classification. Conversely a low-clearance user's
   uploads are readable by everyone with ≥ that clearance.
6. **Version visibility is filtered.** `GET .../versions` returns only versions at or
   below your clearance (all versions if the doc is shared with you). A `404`/`403` on a
   specific version download means that version exists but is above your clearance — don't
   assume the version number is invalid.
7. **Downloads are raw bytes.** Content endpoints return the decrypted file with an
   `attachment` disposition — use blob downloads, not JSON fetch wrappers.
8. **Pagination styles differ.** Audit entries and alerts use **cursor** pagination
   (`next_cursor` = last `seq`/`id`; pass it back as `cursor`, `null` = done). Document
   search uses **offset** pagination (`limit`/`offset`, plus `total`). Document list has no
   pagination at all.
9. **User list vs lookup.** `GET /v1/users` (full profiles) is admin-only.
   `GET /v1/users/lookup` (id+username prefix search) is for `user` role too — that's the
   one to use in the share picker.
10. **Session is revalidated per request.** Admin disable, role change, password reset,
    MFA reset, or session revoke all take effect on the very next call — a stale SPA will
    start getting `401`/`403` mid-session. Re-fetch `/me` on `401`/`403` storms and on app
    focus.
11. **Time formats.** All datetimes are ISO-8601; send timezone-aware values for
    `occurred_after`/`occurred_before`/`created_after`/`created_before` filters (a naive
    datetime → `422`).
12. **Demo data for development.** `uv run python -m app seed-demo` (dev only) creates
    five fixed users — `demo-admin`, `demo-auditor`, `demo-officer-low` (clearance 3),
    `demo-officer-mid` (4), `demo-officer-high` (5) — each with password and TOTP secret
    in `app/demo_constants.py`. Passwords look like `DemoLow!Passw0rd2026`; TOTP secrets
    are base32 strings usable with any authenticator app or `pyotp`. Never seed this in
    prod.
13. **Passwords.** Minimum 12 characters everywhere (create user, reset password, admin
    CLI). There is no self-service password change endpoint — admins reset via
    `POST /v1/users/{id}/reset-password`.
14. **No websockets/SSE.** Everything is request/response; poll for alerts/audit updates.

## Quick start checklist for the SPA

1. `GET /readyz` → show offline banner if not ok.
2. `GET /v1/auth/me` with credentials → if `401`, show login.
3. Login → handle `mfa_required` → TOTP verify → `UserProfile`.
4. If `mfa_enrolled === false` → enrollment flow (`enroll/start` → render QR/secret →
   `enroll/confirm`).
5. Branch UI on `role`: `user` → documents/shares/lookup; `admin` → users/alerts;
   `auditor` → audit/alerts. Documents UI only for `user`.
6. Centralized fetch wrapper: `credentials: 'include'`, JSON by default, `FormData` for
   uploads, blob handling for `/content` and `/audit/export`, and a `401 → redirect to
   login` interceptor.
