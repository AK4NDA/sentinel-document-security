# Frontend Integration Guide

How to call the Classified Document Access Control API from a web frontend.
This covers authentication, every endpoint, request and response shapes, the
error catalog, and the security behaviors the UI must respect.

Base URL examples: `http://localhost:8000` in development,
`https://your-domain` in production. All API routes live under `/v1` except
the two health probes.

## 1. Conventions

- JSON request and response bodies. File downloads return raw bytes.
- UUIDs are strings. Timestamps are ISO 8601 strings. Timezone aware.
- `role` is a string: `"admin"`, `"user"`, or `"auditor"`.
- `classification` is an integer rank:

  | Value | Label        |
  | ----- | ------------ |
  | 1     | Unclassified |
  | 2     | Restricted   |
  | 3     | Confidential |
  | 4     | Secret       |
  | 5     | Top Secret   |

- Errors use FastAPI's default envelope: `{"detail": "..."}`. Some errors put
  a structured object in `detail` instead of a string; always check the type
  before rendering.
- Validation failures return `422` with `detail` as a list of issue objects.
- The API never returns the session token in a response body. You cannot use
  `Authorization: Bearer` from a browser because the token is only ever set
  as an HttpOnly cookie. Always authenticate with cookies (see section 2).

## 2. Authentication and sessions

Sessions are opaque tokens stored server side. On login the API sets a cookie:

- Name: `session` (configurable via `SESSION_COOKIE_NAME`)
- `HttpOnly`: JavaScript cannot read it, by design
- `SameSite=Lax`
- `Secure`: only when the backend runs with `ENV=prod`
- Path `/`, sliding expiry (8 hours by default, renewed on activity)

### CORS requirement

If the frontend is served from a different origin than the API, the backend
must be started with `CORS_ORIGINS` listing the frontend origin(s), for
example `CORS_ORIGINS=https://app.example.com`. Credentials are allowed.
Every fetch must use `credentials: "include"` (or `withCredentials` in
Axios). Without this the cookie is never sent and every call returns 401.

If frontend and API share an origin (for example nginx proxies `/v1` and
`/healthz` to the same host), no CORS configuration is needed and plain
same origin fetches work.

### Login flow

`POST /v1/auth/login`

```json
{ "username": "jsmith", "password": "correct horse battery" }
```

Two possible 200 responses:

1. MFA not required (user has no TOTP enrolled):

```json
{
  "id": "uuid",
  "username": "jsmith",
  "email": "jsmith@example.com",
  "display_name": "J. Smith",
  "role": "user",
  "clearance": 4,
  "is_active": true,
  "mfa_enrolled": false,
  "created_at": "2026-11-01T12:00:00Z"
}
```

2. MFA required (user has TOTP enrolled):

```json
{ "mfa_required": true, "pending_token": "...", "expires_in": 300 }
```

Distinguish the two by the presence of `mfa_required`. When you get
`mfa_required: true`, route to the MFA code screen and call
`POST /v1/auth/mfa/verify` with `{ "pending_token": "...", "code": "123456" }`.
The `pending_token` expires after `expires_in` seconds (300 by default);
if it lapses the user must log in again.

### The MFA enrollment gate (important)

Any authenticated user whose `mfa_enrolled` is `false` is blocked from every
endpoint except `/v1/auth/mfa/enroll/start`, `/v1/auth/mfa/enroll/confirm`,
`/v1/auth/me`, and `/v1/auth/logout`. Those calls return
`403 {"detail": "mfa enrollment required"}`.

So after a successful login where `mfa_enrolled` is `false`, the UI must send
the user straight to MFA enrollment before anything else works. This applies
the very first time a new account logs in.

### MFA enrollment

1. `POST /v1/auth/mfa/enroll/start` (authenticated, enrollment exempt)

   Returns:

   ```json
   {
     "secret": "BASE32SECRET",
     "otpauth_uri": "otpauth://totp/Sentinel:jsmith?secret=...&issuer=Sentinel",
     "qr_svg": "<svg ...>...</svg>"
   }
   ```

   Render `qr_svg` directly (it is an inline SVG string, sanitize nothing,
   it comes from the server). Also offer the `secret` for manual entry.

2. `POST /v1/auth/mfa/enroll/confirm` with `{ "code": "123456" }`

   Returns the updated `UserProfile` with `mfa_enrolled: true`. Wrong codes
   return `401 {"detail": "invalid code"}`; calling start again after
   enrollment returns `403 {"detail": "mfa already enrolled"}`.

### Logout and session checks

- `POST /v1/auth/logout` returns `204` and clears the cookie.
- `GET /v1/auth/me` returns the `UserProfile`. Use it on app start to check
  session validity and to refresh role/clearance after admin changes (the
  backend re-reads the user every request, so changes apply immediately).
- `401 {"detail": "authentication required"}` means no cookie/token was sent.
- `401 {"detail": "invalid session"}` means the session expired or was
  revoked. Route the user to login.
- `403 {"detail": "mfa enrollment required"}` means send them to enrollment.

## 3. Role model and what each role can see

| Capability                    | admin | user (officer) | auditor |
| ----------------------------- | ----- | -------------- | ------- |
| Documents (all actions)       | no    | yes            | no      |
| User administration           | yes   | lookup only    | no      |
| Audit log browse/export/verify| no    | no             | yes     |
| Alerts list/acknowledge       | yes   | no             | yes     |

Auditors authenticate but reach no document data at all; any auditor call to
a document endpoint returns `403`. Build navigation per role from
`UserProfile.role`.

## 4. Endpoint reference

### Health (no auth)

| Method | Path       | Response                          |
| ------ | ---------- | --------------------------------- |
| GET    | `/healthz` | `{"status": "ok"}`                |
| GET    | `/readyz`  | `{"status": "ok"}` or `503`       |

`/readyz` also checks the database. Use `/healthz` for load balancer pings
and `/readyz` before declaring the deploy healthy.

### Auth (`/v1/auth`)

| Method | Path                  | Body                                | Success        |
| ------ | --------------------- | ----------------------------------- | -------------- |
| POST   | `/login`              | `{username, password}`              | 200 profile or MFA challenge |
| POST   | `/mfa/verify`         | `{pending_token, code}`             | 200 profile    |
| POST   | `/mfa/enroll/start`   | none                                | 200 enroll info |
| POST   | `/mfa/enroll/confirm` | `{code}`                            | 200 profile    |
| POST   | `/logout`             | none                                | 204            |
| GET    | `/me`                 | none                                | 200 profile    |

### Users (`/v1/users`)

| Method | Path                          | Role    | Notes |
| ------ | ----------------------------- | ------- | ----- |
| GET    | `/lookup?username=&limit=`    | user+   | Prefix search, min 2 chars, max 20 results. For the share picker. |
| POST   | ``                            | admin   | Create user. `role` cannot be `"admin"`. |
| GET    | ``                            | admin   | List all users. |
| PATCH  | `/{user_id}`                  | admin   | Body `{role?, clearance?}`, at least one required. |
| POST   | `/{user_id}/disable`          | admin   | 204. Kills pending MFA challenges; sessions die on next request because the user row is re-read. |
| POST   | `/{user_id}/enable`           | admin   | 204. |
| POST   | `/{user_id}/sessions/revoke`  | admin   | 204. Force logout everywhere. |
| POST   | `/{user_id}/reset-password`   | admin   | Body `{new_password}` min 12 chars. Revokes all sessions and clears lockout. |
| POST   | `/{user_id}/mfa/reset`        | admin   | 204. Clears TOTP so the user must re-enroll. |

Create user body:

```json
{
  "username": "jsmith",
  "email": "jsmith@example.com",
  "password": "at least 12 characters",
  "role": "user",
  "clearance": 3,
  "display_name": "J. Smith"
}
```

`username` allows letters, digits, `_`, `.`, `-` (3 to 64 chars).
`clearance` defaults to 1 if omitted. `display_name` optional.

Note: enabling a previously disabled account can revive its unexpired
sessions. If you disable for compromise, also call `sessions/revoke`.

### Documents (`/v1/documents`, role `user` only)

**There is no classification field on upload.** A document's classification
is automatically set to the uploading user's clearance, and each new version
gets the clearance of whoever uploaded that version. The UI cannot choose or
change classification; display it, do not edit it.

| Method | Path                                  | Notes |
| ------ | ------------------------------------- | ----- |
| POST   | ``                                    | Upload, `multipart/form-data` |
| GET    | ``                                    | List own documents |
| GET    | `/search?q=&limit=&offset=`           | Full text search |
| GET    | `/{doc_id}`                           | Metadata |
| GET    | `/{doc_id}/content`                   | Download bytes |
| POST   | `/{doc_id}/versions`                  | New version, multipart |
| GET    | `/{doc_id}/versions`                  | Version list |
| GET    | `/{doc_id}/versions/{n}/content`      | Download one version |
| POST   | `/{doc_id}/versions/{n}/restore`      | Restore as new latest version |
| PATCH  | `/{doc_id}`                           | Move/unfile: `{"folder_id": "uuid" \| null}`, field required |
| DELETE | `/{doc_id}`                           | Delete document |
| GET    | `/{doc_id}/shares`                    | List shares (owner only) |
| POST   | `/{doc_id}/shares`                    | Grant share `{user_id}` |
| DELETE | `/{doc_id}/shares/{user_id}`          | Revoke share |

Upload form fields:

- `file`: the binary file (required)
- `title`: 1 to 300 chars (required)
- `description`: up to 2000 chars (optional)

Limits: 25 MB max per file. Allowed MIME types only:

`application/pdf`, `image/png`, `image/jpeg`, `image/gif`, `image/webp`,
`text/plain`, `text/markdown`, `text/csv`, and the OOXML types for `.docx`,
`.xlsx`, `.pptx`.

The MIME type is read from the file part's `Content-Type` header, which the
browser sets from the file extension. Renaming a `.exe` to `.pdf` will be
rejected only if the browser reports a non allowlisted type; do not rely on
client side checks alone, the server enforces it.

`DocumentMeta` response:

```json
{
  "id": "uuid",
  "title": "Quarterly Report",
  "description": null,
  "owner_id": "uuid",
  "folder_id": "uuid" | null,
  "classification": 4,
  "created_at": "...",
  "updated_at": "..."
}
```

`folder_id` is only populated for your own documents; other readers see `null`
because folder identity is private to the owner. Upload and `PATCH /{doc_id}`
accept `folder_id` to file, move, or unfile (explicit `null`); the field is
required on PATCH, so an empty body is `422`. See Folders below.

`GET /{doc_id}/content` returns the decrypted bytes with the stored MIME
type and a `Content-Disposition: attachment` header, so browsers download
rather than render. To preview inline you must fetch the blob yourself and
create an object URL; images, PDFs, and text previews are feasible this way.

Search: `q` is 1 to 200 chars, `limit` 1 to 200 (default 50), `offset`
pagination. Matching is token AND style on extracted plain text plus title
and description; there are no snippets or ranking, results are metadata
only. A query with no usable terms returns `422`. Search results are already
filtered by your clearance and shares; documents you cannot read simply
do not appear, which is intentional and must not be surfaced as an error.

Versions: `GET /{doc_id}/versions` returns `VersionMeta` rows with
`version_number`, `classification`, `size_bytes`, `mime_type`, `created_by`
(username), `created_at`, `is_current`. Restore appends a new version
copied from the old one; history is append only, nothing is rewritten.
Restore of the current version returns `409`.

### Shares

- `GET /v1/shares/mine` (role `user`): documents shared **with** you.
  Returns `{documents: [{id, title, description, classification, owner,
  shared_at}]}`. Reading a shared document works through the normal
document endpoints; the response does not tell you it came via a share.
- `POST /v1/documents/{doc_id}/shares` with `{"user_id": "uuid"}`: owner
  only. Returns `201` on new grant, `200` if the share already exists
  (idempotent). Granting again after revoke reactivates the same row.
- `DELETE /v1/documents/{doc_id}/shares/{user_id}`: owner only, `204`.
  Revoking a share that is not active returns `404`.
- `GET /v1/documents/{doc_id}/shares`: owner only, includes revoked shares
  with `revoked_at`/`revoked_by` populated.

Share rules to reflect in the UI:

- Only the document owner can grant, list, or revoke.
- The grantee must be an active account with role `user`; admins and
  auditors cannot receive shares.
- You cannot share with yourself (`409`).
- A share grants read access to the document and all its versions
  regardless of the grantee's clearance. It never grants write access.
- Grantee lookup uses `GET /v1/users/lookup?username=<prefix>`; requires at
  least 2 characters.

### Folders (`/v1/folders`, role `user` only)

Personal flat folders for organizing your documents. Each folder has a
`classification` (1 to 5) that gates browsing its contents, never the
documents themselves: a document inside a high folder stays readable through
the normal document rules.

| Method | Path | Notes |
| ------ | ---- | ----- |
| POST   | ``   | Create `{name, classification}` |
| GET    | ``   | List own folders, all levels, with `document_count` |
| GET    | `/{folder_id}` | Folder detail |
| PATCH  | `/{folder_id}` | Rename and/or relevel `{name?, classification?}` |
| DELETE | `/{folder_id}` | `409` while non empty |
| GET    | `/{folder_id}/documents` | Paginated readable contents |

Rules: names unique per owner case-insensitively; non-owners and missing ids
both get `404`; a folder above your clearance shows in your list but its
contents return `403`. Filing uses `folder_id` on upload or
`PATCH /v1/documents/{id}` and never creates a new version.

### Admin user management

Covered above under `/v1/users`. Admins cannot create other admins through
the API (`role: "admin"` in create returns `422`). Admins also cannot
demote themselves (`409 {"detail": {"reason": "self_demotion"}}`) or disable
themselves.

### Audit (`/v1/audit`, role `auditor` only)

| Method | Path        | Notes |
| ------ | ----------- | ----- |
| GET    | `/entries`  | Cursor paginated, filterable |
| GET    | `/export`   | Stream CSV or JSONL file |
| POST   | `/verify`   | Recompute hash chain |

`GET /entries` params: `cursor` (last `seq` seen), `limit` (1 to 200,
default 50), `actor_username`, `action`, `outcome` (`allowed`|`denied`),
`target_type`, `target_id`, `occurred_after`, `occurred_before` (ISO
datetimes). Response: `{entries: [...], next_cursor: int|null}`. Pass
`next_cursor` back as `cursor` for the next page; `null` means done.

`AuditEntry` fields: `seq`, `id`, `occurred_at`, `actor_id`,
`actor_username`, `actor_role`, `action`, `outcome`, `target_type`,
`target_id`, `details` (arbitrary JSON), `prev_hash`, `hash`.

`GET /export` requires `format=csv` or `format=json` (JSON means JSONL, one
JSON object per line). Accepts the same filters as entries. Response is a
file download; check the `X-Export-Truncated: true` header to warn the user
the file was capped. Each export is itself written to the audit log.

`POST /verify` returns:

```json
{
  "valid": true,
  "checked_count": 128,
  "head_hash": "abc...",
  "bad_seq_numbers": []
}
```

`valid: false` with non empty `bad_seq_numbers` means tampering. Show this
prominently; it is the product's core promise.

### Alerts (`/v1/alerts`, roles `admin` and `auditor`)

| Method | Path                        | Notes |
| ------ | --------------------------- | ----- |
| GET    | ``                          | List with filters |
| POST   | `/{alert_id}/acknowledge`   | Acknowledge |

List params: `state` (`open`|`acknowledged`), `alert_type`
(`denied_access`|`sensitive_read`|`privilege_change`|`chain_tamper`),
`actor_username`, `created_after`, `created_before`, `cursor`, `limit`.
Response `{items: [...], next_cursor}`.

`AlertOut`: `id`, `alert_type`, `state`, `actor_id`, `actor_username`,
`summary` (JSON, human readable description of the event), `audit_seq`
(link back to the audit entry), `acknowledged_by_*`, `created_at`.

Acknowledge errors: `404` unknown alert, `403` cannot acknowledge your own
alert, `409` already acknowledged.

## 5. Error catalog

Every error body is `{"detail": ...}` unless noted.

| Status | `detail` | Meaning | UI handling |
| ------ | -------- | ------- | ----------- |
| 401    | `"authentication required"` | No session cookie sent | Redirect to login |
| 401    | `"invalid session"` | Session expired or revoked | Redirect to login, clear cached profile |
| 401    | `"invalid credentials"` | Bad username/password or bad MFA code | Inline error on the form |
| 403    | `"mfa enrollment required"` | User must enroll TOTP first | Route to enrollment screen |
| 403    | `"mfa already enrolled"` | Enroll start called twice | Show "already set up" state |
| 403    | `"forbidden"` | Role denial or policy denial (clearance, ownership rules on reads) | Generic "you do not have access"; do not distinguish reasons |
| 403    | `"cannot acknowledge own alert"` | Trying to ack your own alert | Hide/disable the button for own alerts |
| 404    | `"not found"` | Missing resource OR hidden from you | Treat as "does not exist or no access"; the API deliberately does not reveal which |
| 404    | `"user not found"` | Admin action on unknown user | Show not found message |
| 404    | `"alert not found"` | Unknown alert id | Refresh list |
| 409    | `"username or email already exists"` | Duplicate user | Inline form error |
| 409    | `{"reason": "self_demotion"}` etc. | Admin self protection | Show the specific reason |
| 409    | `{"reason": "already_disabled"}` etc. | State conflict on enable/disable | Refresh user row |
| 409    | `{"reason": "self_share"}` / `"grantee_disabled"` / `"grantee_role"` | Share grant rejected | Inline error near the picker |
| 409    | `"version conflict"` / `"version is already current"` | Concurrent edit or restoring current | Refresh versions and retry |
| 413    | `"file too large"` | Over 25 MB | Inline error, suggest smaller file |
| 415    | `"unsupported media type"` | MIME not allowlisted | Inline error listing allowed types |
| 422    | string or list | Validation failure (bad UUID, missing field, bad enum, empty search terms) | Field level errors from the list form |
| 429    | `"Rate limit exceeded: ..."` | slowapi throttle (per IP or per session) | Back off, show retry hint |
| 429    | `{"reason": "locked", "retry_after_seconds": N}` | Account locked after repeated auth failures | Show countdown, disable form for N seconds |
| 500    | `"integrity check failed"` | Stored file hash mismatch | Serious: tell user to contact admin, do not retry silently |

Two different 429 shapes exist: the string detail comes from the rate
limiter, the object detail comes from account lockout. Check
`typeof detail`.

## 6. Frontend behavior rules

- **Denied attempts are audited.** Every 403 your UI triggers is written to
  the tamper evident audit log and can raise an alert for admins. Do not
  probe endpoints to test permissions; use `UserProfile.role` and
  `clearance` to hide or disable UI, and treat server denials as final.
- **404 is ambiguous by design.** The API returns 404 both for missing
  documents and for documents you may not manage (shares) or that are above
  your clearance in some paths. Never infer existence from a 404.
- **Search and lists never leak.** Documents above your clearance simply do
  not appear. Do not add "you might also try" hints that reveal hidden
  documents.
- **Shares bypass clearance for reads.** A grantee sees shared documents in
  `/v1/shares/mine` and can download them even above their clearance. This
  is intended; label shared docs in the UI so users understand why they can
  read something their clearance would normally block.
- **Session is sliding.** There is no refresh token. If the user is active,
  the session keeps living; after 8 idle hours they get 401 and must log in
  again. Poll `/v1/auth/me` on app load only, not on a timer.
- **Admin changes apply immediately.** Role, clearance, disable, and
  session revocation take effect on the target's next request because the
  backend re-reads the user every call. If you cache the profile, refresh it
  on 403 `"forbidden"` responses.
- **Rate limits to respect in UI:** auth endpoints 10/min per IP (login,
  MFA verify, enroll), search 30/min, audit endpoints 30/min per session,
  everything else 100/min per IP by default. Disable submit buttons while a
  request is in flight and do not auto retry 429s aggressively.
- **Passwords:** minimum 12 characters everywhere (create user, admin reset).
  There is no self service password change endpoint; only admins can reset.
- **Uploads:** validate size (25 MB) and extension client side for UX, but
  the server is authoritative. Send `FormData` with field names exactly
  `file`, `title`, `description`.
- **Downloads:** content endpoints return `Content-Disposition: attachment`.
  For in app preview, fetch with credentials, wrap in a `Blob`, and use
  `URL.createObjectURL`. Revoke object URLs when done.
- **MFA codes** are exactly 6 digits. TOTP codes rotate every 30 seconds;
  if a user reports "invalid code" right at a boundary, have them wait for
  the next code rather than retrying the same one (retries count toward
  lockout: 5 failures locks for 15 minutes, shared across login, MFA
  verify, and enroll confirm).

## 7. Suggested TypeScript types

```ts
type Role = "admin" | "user" | "auditor";
type Classification = 1 | 2 | 3 | 4 | 5;

interface UserProfile {
  id: string;
  username: string;
  email: string;
  display_name: string | null;
  role: Role;
  clearance: Classification;
  is_active: boolean;
  mfa_enrolled: boolean;
  created_at: string;
}

type LoginResponse = UserProfile | {
  mfa_required: true;
  pending_token: string;
  expires_in: number;
};

interface MfaEnrollStart {
  secret: string;
  otpauth_uri: string;
  qr_svg: string;
}

interface DocumentMeta {
  id: string;
  title: string;
  description: string | null;
  owner_id: string;
  folder_id: string | null;
  classification: Classification;
  created_at: string;
  updated_at: string;
}

interface FolderOut {
  id: string;
  name: string;
  classification: Classification;
  created_at: string;
  updated_at: string;
  document_count: number | null;
}

interface VersionMeta {
  version_number: number;
  classification: Classification;
  size_bytes: number;
  mime_type: string;
  created_by: string;
  created_at: string;
  is_current: boolean;
}

interface ShareOut {
  id: string;
  user_id: string;
  username: string;
  access_level: string;
  granted_by: string;
  created_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
}

interface SharedDocumentOut {
  id: string;
  title: string;
  description: string | null;
  classification: Classification;
  owner: string;
  shared_at: string;
}

interface AuditEntry {
  seq: number;
  id: string;
  occurred_at: string;
  actor_id: string | null;
  actor_username: string | null;
  actor_role: string | null;
  action: string;
  outcome: string;
  target_type: string | null;
  target_id: string | null;
  details: unknown;
  prev_hash: string | null;
  hash: string;
}

interface VerifyResult {
  valid: boolean;
  checked_count: number;
  head_hash: string | null;
  bad_seq_numbers: number[];
}

interface AlertOut {
  id: string;
  alert_type: "denied_access" | "sensitive_read" | "privilege_change" | "chain_tamper";
  state: "open" | "acknowledged";
  actor_id: string | null;
  actor_username: string | null;
  summary: unknown;
  audit_seq: number;
  acknowledged_by_id: string | null;
  acknowledged_by_username: string | null;
  acknowledged_at: string | null;
  created_at: string;
}
```

## 8. Minimal fetch wrapper

```ts
const API = ""; // same origin, or https://api.example.com

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API}${path}`, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (res.status === 204) return undefined as T;
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const err = new ApiError(res.status, body?.detail);
    if (res.status === 401) emit("session-expired");
    throw err;
  }
  return body as T;
}

class ApiError extends Error {
  constructor(public status: number, public detail: unknown) {
    super(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
}
```

For uploads, drop the JSON content type and pass `FormData` directly.
For downloads, use `fetch` + `res.blob()` instead of `api()`.
