# Frontend Product Specification

Product spec for the web frontend of the Classified Document Access Control System.
This document defines **what** the frontend is, **who** it serves, **what** each
screen must do, and the **product rules** the UI must honor. It deliberately does
not specify API endpoints, request shapes, or TypeScript types; the API contract
lives in `docs/frontend-guide.md` and `docs/frontend-integration.md`, which the
build team treats as the integration reference. Where this spec and those guides
disagree, the guides win on mechanics and this spec wins on user-visible behavior.

Companion documents:

- `docs/frontend-guide.md`: endpoint reference, error catalog, fetch patterns
- `docs/frontend-integration.md`: auth/session deep dive, rate limits, gotchas
- `docs/specs/0016-vault-browse-and-discovery/`: vault browse contract
- `docs/specs/0017-step-up-auth-sensitive-reads/`: step up download contract
- `docs/scope/scope.md`: backend scope and status

## 1. Purpose and context

The backend is a document vault enforcing Bell-LaPadula rules plus role based
access control, deny by default, with AES-GCM encrypted storage and a tamper
evident audit log. Until now it has been API only. The frontend is the first
human interface to that vault and must make a deliberately hostile security
posture legible to three very different users without weakening it.

The frontend's job is not to add capability. It is to:

1. Let officers find, read, upload, version, organize, and share documents they
   are permitted to touch, and understand *why* when they are not.
2. Let admins run the user base and watch alerts, without ever exposing document
   content.
3. Let auditors prove the integrity of the log, export it, and watch alerts,
   without ever exposing document content.
4. Make the audit trail visible enough that users trust the system, and quiet
   enough that routine work is not drowned in it.

Every screen is a projection of backend policy. The UI may hide or disable
controls for usability, but it must never be the thing that enforces access.

## 2. Users and roles

Three roles exist. Navigation, landing page, and visible features are determined
solely by `UserProfile.role` returned by the backend.

| Role | Who | Can do in the UI |
| --- | --- | --- |
| `user` (officer) | Clears users who own and handle documents | Vault browse, search, upload, read, version, restore, delete, folders, shares, personal profile |
| `admin` | Account and security operators | User administration (create, edit role/clearance, disable/enable, revoke sessions, reset password, reset MFA), alerts list and acknowledge. **No documents, no audit log** |
| `auditor` | Compliance and forensic reviewers | Audit log browse with filters, audit export (CSV/JSONL), chain verification, alerts list and acknowledge. **No documents, no users** |

All roles share: login, MFA enrollment, MFA challenge, logout, and the "me"
screen.

### Clearance

`clearance` is an integer 1 to 5 displayed with a label:

| Value | Label |
| --- | --- |
| 1 | Unclassified |
| 2 | Restricted |
| 3 | Confidential |
| 4 | Secret |
| 5 | Top Secret |

Clearance is a property of the user, not a choice they make per action. Document
classification is stamped from the uploader's clearance; the UI shows the
classification but never lets anyone pick or edit it.

## 3. Product principles

These are non-negotiable and apply to every screen.

1. **Deny by default, silently.** Documents above a user's clearance simply do
   not appear in lists, search, vault browse, or folder contents. The UI must
   not hint that something exists (no "3 more hidden results", no "ask your
   admin for access to SECRET documents"). A `403`/`404` from the backend is
   rendered as a single generic "You do not have access to this document"
   state; the UI never distinguishes "does not exist" from "exists but you
   cannot have it".
2. **The backend is authoritative.** Role and clearance are used to hide,
   disable, or reorder UI for convenience. Every response is still checked, and
   a `403` that the UI did not predict is handled gracefully and triggers a
   profile refresh (see §6).
3. **Every denial is on the record.** Every `403` the UI causes is written to
   the tamper evident audit log and can raise an alert. The frontend must not
   poll forbidden endpoints, pre-flight permissions by calling protected routes,
   or auto-retry denials.
4. **No secrets in the browser.** Sessions are `HttpOnly` cookies. No token,
   TOTP secret, password, or master key is ever stored in `localStorage`,
   `sessionStorage`, or readable cookies. TOTP secrets shown during enrollment
   live only in component state until enrollment completes.
5. **Downloads are deliberate.** Document bytes are always served as file
   downloads. Inline preview is allowed only through an authenticated fetch to
   a blob URL for types the browser can render (PDF, PNG/JPEG/GIF/WebP, plain
   text, Markdown); anything else downloads. Object URLs are revoked when the
   preview closes.
6. **Fresh second factor for the top two levels.** Reading content classified
   Secret or Top Secret requires a fresh authenticator code within a short
   window. This must feel like a single prompt, not a per-file chore.
7. **Audit is a product feature, not a debug log.** Auditors and admins see the
   same facts the system records. The UI labels outcomes plainly ("Allowed",
   "Denied") and never softens or reinterprets them.

## 4. Information architecture

### 4.1 Unauthenticated

```
/Login ──► (MFA challenge if enrolled) ──► /MFA code ──► app
                                     └──► /MFA enroll (if not enrolled) ──► app
```

### 4.2 Authenticated shell

A single app shell with:

- **Top bar**: product name, current user's display name and role badge,
  clearance badge (officers only), alerts bell with open count (admin and
  auditor), user menu (Profile, Logout).
- **Left nav** (role filtered):

| Nav item | `user` | `admin` | `auditor` |
| --- | :-: | :-: | :-: |
| Vault | x | | |
| Search | x | | |
| Shared with me | x | | |
| Folders | x | | |
| Users | | x | |
| Audit log | | | x |
| Alerts | x* | x | x |
| Profile | x | x | x |

\* Alerts for officers are in-app records only and mostly empty; if the backend
returns `403` for officers on `/v1/alerts`, hide the nav item for `user`.
Confirm against the live API during `/check verify`.

- **Landing route** after login: `user` → Vault; `admin` → Users; `auditor` →
  Audit log.

### 4.3 Route map

| Route | Role | Purpose |
| --- | --- | --- |
| `/login` | anon | Username + password |
| `/mfa` | anon (pending) | 6 digit TOTP entry for login challenge |
| `/mfa/enroll` | auth, unenrolled | QR + secret + confirm code |
| `/vault` | user | Browse every readable document |
| `/vault/:id` | user | Document detail: metadata, versions, shares, actions |
| `/search` | user | Full text search with filters and paging |
| `/shared` | user | Documents shared with me |
| `/folders` | user | Folder tree/list and contents |
| `/folders/:id` | user | Folder contents |
| `/upload` | user | Upload new document (also reachable from Vault) |
| `/users` | admin | User list |
| `/users/new` | admin | Create user |
| `/users/:id` | admin | Edit role/clearance, disable/enable, reset password, reset MFA, revoke sessions |
| `/audit` | auditor | Audit entries with filters and cursor paging |
| `/audit/export` | auditor | Export dialog (format, filters, download) |
| `/audit/verify` | auditor | Run chain verification, show result |
| `/alerts` | admin, auditor | Alert feed with filters and acknowledge |
| `/profile` | all | Own profile, own clearance, own MFA status |
| `/step-up` | user (modal) | Fresh TOTP prompt for sensitive downloads |

Exact paths may change during `/architect`; the table fixes the set of screens.

## 5. Screens and acceptance criteria

Each screen lists the user-visible behavior. API mechanics are in the guides.
Acceptance criteria are written so `/check verify` can exercise them through the
UI or, where the UI is not yet built, through the API plus a DOM check.

### 5.1 Login (`/login`)

- Username and password fields; password minimum 12 characters is communicated
  only on the admin create/reset forms, not here.
- Submit is disabled while a request is in flight.
- Bad credentials show an inline error ("Invalid username or password") and do
  not reveal which field was wrong.
- Account lockout (`429` with `reason: "locked"`) shows a countdown using
  `retry_after_seconds` and disables the form until it elapses.
- Rate limit `429` (string detail) shows "Too many attempts, try again in a
  moment" with a short backoff; never auto retries.
- On success with `mfa_required: true` → `/mfa`.
- On success with `mfa_enrolled: false` → `/mfa/enroll` (the gate, §5.3).
- On success otherwise → role landing route.

### 5.2 MFA challenge (`/mfa`)

- Single 6 digit code input, numeric keypad friendly, auto-submit on sixth
  digit.
- Shows the pending token's remaining lifetime (`expires_in`, default 300 s) as
  a countdown; on expiry return to `/login` with a notice.
- Wrong code: inline error, attempt counter not shown, input cleared.
- After 5 failures the account locks; show the lockout countdown.
- "Use a different account" returns to `/login` and discards the pending token.
- Success → role landing route.

### 5.3 MFA enrollment (`/mfa/enroll`)

Shown to any authenticated user with `mfa_enrolled: false`. This is a hard gate:
until enrollment completes, no other screen may call protected routes.

- Step 1: display the QR code rendered from the server-provided SVG (rendered
  as-is; do not sanitize or regenerate) and the base32 secret in a copyable
  field for manual entry. Offer "Open in authenticator app" via the `otpauth`
  URI.
- Step 2: 6 digit code input; wrong code shows inline error; success updates
  the profile to `mfa_enrolled: true` and routes to the landing page.
- A "Log out" escape is always available.
- The secret is not persisted anywhere after the screen unmounts.

### 5.4 App shell and session handling

- On app load: `GET /v1/auth/me`. `401` → `/login`. `200` → render shell.
- A `401` on any API call clears cached profile and routes to `/login` with a
  toast "Your session has expired". Do not retry.
- A `403` with detail `"mfa enrollment required"` routes to `/mfa/enroll`.
- A `403` that the UI did not predict (role or clearance changed mid session)
  refreshes `/me` once and re-renders navigation; if still forbidden, shows the
  generic no-access state.
- On window focus, refresh `/me` (cheap, ensures disable/role changes apply).
- No polling of `/me` on a timer.
- Logout calls the backend logout, clears local state, routes to `/login`.

### 5.5 Vault (`/vault`) — officer

The primary screen. Lists **every document the officer may read**: their own,
others' at or below their clearance, and documents shared to them (even above
clearance). This is the same set direct reads would admit.

- Columns: Title, Classification badge, Owner (username; "You" for own),
  Access basis badge, Folder (own docs only), Updated, Size not available →
  omit.
- **Access basis** is shown as a small badge: `Own`, `Shared`, or `Clearance`.
  `Shared` rows get an info tooltip: "Shared with you by <owner>; readable
  regardless of your clearance." This is the one place the UI explains why a
  user can read something above their clearance.
- Classification badge uses the label table in §2 and a color scale that is
  consistent across the whole app (recommend: neutral → green → amber → orange
  → red; final palette is a design decision).
- Filters: Classification (1–5 or "Any"), Owner (username text, server side),
  Folder (own folders only, optional), Access basis (optional). Filters compose
  and are reflected in the URL query string so views are shareable and
  back/forward works.
- Pagination: offset based, page size selector (25/50/100, default 50), shows
  "Showing X–Y of Z". Z is the server `total`.
- Row click → `/vault/:id`. No row-level actions on the list; all actions live
  on the detail screen to keep the list calm.
- Empty state: "No documents match." with a Clear filters button. First-time
  empty vault (no filters): "Your vault is empty. Upload your first document."
- Loading: skeleton rows. Error: inline banner with retry.

Acceptance:
- AC-V1: An officer with clearance 3 sees own documents at all classifications
  they own (subject to backend rules), other users' documents at classification
  ≤ 3, and any document shared to them regardless of classification. Documents
  above 3 with no share do not appear and no count hints at them.
- AC-V2: `access` badge matches the backend value; `Shared` badge appears only
  when the share is what admits the read.
- AC-V3: Filtering by classification and owner narrows results; unknown owner
  yields an empty page, not an error.
- AC-V4: Paging beyond the end shows an empty page with the real total in the
  footer.
- AC-V5: Every vault call is audited server side; the UI does not need to show
  this but must not suppress it.

### 5.6 Document detail (`/vault/:id`) — officer

- Header: title, classification badge, owner, created/updated timestamps,
  folder (own only), description.
- **Access basis** banner when `access = shared` or when the document
  classification is above the user's clearance but a share admits it: "Shared
  with you by <owner>."
- Actions (owner only unless noted):
  - **Download** current version → triggers the download helper (§5.12).
  - **New version** → upload form (file, optional title/description override,
    optional folder move). Classification of the new version is the uploader's
    clearance; show that as read-only text before submit.
  - **Move to folder** / **Remove from folder** → folder picker (own folders at
    or below clearance) or "Unfiled".
  - **Rename / edit description** is **not** supported by the backend; do not
    show it.
  - **Delete** → confirmation dialog stating the document and all versions will
    be removed and this is audited. Irreversible.
  - **Share** → share panel (§5.9).
- **Non-owner cleared reader** sees: metadata, Download, and the versions list
  (filtered by their clearance). No edit, version, folder, delete, or share
  controls. The UI hides them; the backend would deny anyway.
- **Versions** section: table of `VersionMeta` (version number, classification,
  size, MIME, uploaded by, date, "Current" badge). Each row has Download. Only
  versions at or below the reader's clearance appear (all versions if shared).
  A version that exists but is above clearance is simply absent; the UI does
  not show a gap or "hidden version" row.
- **Restore** (owner only, not on current version): confirmation dialog
  explaining restore appends a new latest version copied from the old one;
  history is not rewritten. Restoring the current version is not offered.
- Not found / forbidden → generic "Document not found or you do not have
  access" page with a back link. Never distinguish.

Acceptance:
- AC-D1: Owner sees all actions; non-owner sees read-only view; admin/auditor
  never reach this route (backend denies, UI routes them away).
- AC-D2: Download of a Secret/Top Secret current version triggers step up (§5.12)
  before bytes are fetched.
- AC-D3: Download of a Secret/Top Secret *historical* version triggers step up
  even if the current version is Confidential, and vice versa (gate is per
  version served).
- AC-D4: Restore creates a new version; the versions list updates; audit shows
  `document.version_restore`.
- AC-D5: Delete requires explicit confirmation; after delete the vault list no
  longer shows the document.

### 5.7 Search (`/search`) — officer

- Single search box, debounced (≥300 ms) or explicit submit; `q` 1–200 chars.
- Results reuse the Vault row component but without folder column; columns:
  Title, Classification, Owner, Access basis is **not** returned by search →
  omit the badge, Updated.
- Pagination: offset based with `total`; page size 25/50/100.
- Empty query or query with no usable terms → inline hint "Enter a search term."
- No results → "No documents match '<q>'."
- Search covers extracted text of PDF/DOCX/XLSX/PPTX/TXT/MD/CSV plus title and
  description. Images have no text extraction; a help tooltip on the search box
  says "Search covers text in documents; image content is not searchable."
- Rate limit 30/min: show a gentle "Searching too fast, slow down" message on
  `429` and disable further submits for a few seconds.
- Search results never reveal hidden documents; same non-leak rule as Vault.

Acceptance:
- AC-S1: A term that appears only in a document above the officer's clearance
  (no share) returns nothing, and no UI element suggests otherwise.
- AC-S2: A term in a shared document above clearance **is** found.
- AC-S3: Paging and total behave as in Vault.

### 5.8 Shared with me (`/shared`) — officer

- Lists documents others shared with the officer: title, description,
  classification, owner username, shared date.
- Read-only: clicking opens `/vault/:id` (the document detail renders in
  non-owner mode). No share management here.
- Classification may be above the officer's clearance; the `Shared` explanation
  banner on the detail screen covers this.
- Empty state: "Nothing has been shared with you."

### 5.9 Shares panel (on document detail, owner only)

- List current and revoked shares: username, granted by, granted at, revoked at/by.
- **Grant**: user picker backed by prefix lookup (min 2 chars, max 20 results,
  debounced). Only active `user` role accounts are eligible; the backend
  enforces this. Show "No users found" for unknown prefixes.
- Grant is idempotent: granting an existing share shows "Already shared" and
  does not error.
- **Revoke**: per-row action with confirmation; takes effect immediately.
- Errors: self-share, disabled grantee, admin/auditor grantee → inline message
  from the backend.
- Rate limit on lookup (30/min): debounce and show "Too many lookups" on `429`.

### 5.10 Folders (`/folders`, `/folders/:id`) — officer

- Flat list of the officer's own folders, each showing name, classification
  badge, document count, created date. Names are unique per owner
  case-insensitively; duplicate → inline error.
- **Create folder**: name (≤200 chars) + classification (1–5). The classification
  gates browsing the folder's contents only; it does not change any document's
  classification. Explain this in a one-line helper text: "Folder classification
  limits who can browse this folder's contents. Documents inside keep their own
  classification."
- **Folder detail**: paginated list of documents inside (same row component as
  Vault, `folder_id` populated). Contents endpoint returns `403` if the folder's
  classification is above the officer's clearance — but the officer created it,
  so this only happens if their clearance was lowered; show "This folder is
  classified above your current clearance."
- **Edit**: rename and/or change classification (at least one field).
- **Delete**: only when empty; backend returns `409` while any document is
  filed inside → show "Move or delete the documents in this folder first."
- Filing a document happens from the document detail (Move to folder) or the
  upload form (optional folder picker). Filing never creates a new version.
- Non-owner or nonexistent folder id → generic not found.

### 5.11 Upload and new version (`/upload`, inline on detail)

- Fields: file picker, title (required, ≤300), description (optional, ≤2000),
  folder (optional, own folders at or below clearance).
- Client-side pre-checks for UX only: size ≤ 25 MB, extension in allowlist
  (pdf, png, jpg/jpeg, gif, webp, txt, md, csv, docx, xlsx, pptx). Show the
  allowlist in the helper text. Server is authoritative; its `413`/`415` errors
  are rendered inline.
- Show a read-only "Classification: <user's clearance label>" line explaining
  the document will be stamped with the officer's clearance.
- For new version: same file picker; title/description optional overrides;
  show current version number that will be superseded.
- On success → navigate to the document detail (or stay with a toast on new
  version).
- Upload is `multipart/form-data`; never JSON.

Acceptance:
- AC-U1: A 30 MB file is rejected client side with "Files must be 25 MB or
  smaller" and never sent.
- AC-U2: A `.exe` renamed to `.pdf` is rejected by the server with the
  unsupported media type message; the UI shows the allowlist.
- AC-U3: After upload the document appears in Vault with classification equal
  to the uploader's clearance.

### 5.12 Step up download helper (cross-cutting, officer)

Secret and Top Secret content downloads require a fresh TOTP code within a
short window (default 5 minutes). One step up covers all sensitive downloads
until the grant expires.

Flow (implemented once, used by every download trigger: Vault row download
icon if added, document detail Download, version row Download, preview):

1. Attempt download with any existing grant token (kept in memory only, never
   persisted).
2. If the server returns `403` with `detail.reason = "step_up_required"`:
   - Open the step-up modal (§5.13) with the `challenge_token`.
   - On confirm success, receive `grant_token` + `expires_in`; store in memory
     with an expiry timestamp; retry the download with the
     `X-Step-Up-Grant` header.
   - If the grant expires mid-session, the next sensitive download re-prompts
     transparently.
3. If the server returns `403` with `detail.reason = "invalid"` or `"expired"`
   grant semantics, treat as no grant and go to step 2 (the backend mints a
   fresh challenge each time).
4. Downloads at or below Confidential never trigger this; a grant header on
   those is ignored by the backend and the UI should not send it.
5. Concurrent sensitive downloads must share one in-flight step-up prompt;
   do not stack modals. The newest challenge wins server side, so a stale
   challenge token failing confirm is retried once with the newest challenge.

Acceptance:
- AC-T1: Officer with clearance 5 downloads a Secret document: one code prompt,
  then bytes. Second Secret download within 5 minutes: no prompt.
- AC-T2: Officer with clearance 3 opens a Secret document shared with them:
  metadata loads, Download prompts for step up, then bytes.
- AC-T3: After 5 minutes, the next Secret download prompts again.
- AC-T4: A Confidential document never prompts.
- AC-T5: Closing the modal cancels the download; no partial state.

### 5.13 Step-up modal (`/step-up` as modal)

- Title: "Confirm it's you". Body: "Downloading <CLASSIFICATION_LABEL>
  content requires a fresh authenticator code."
- 6 digit code input, auto-submit, same lockout behavior as login MFA (shared
  counter; 5 failures → 15 minute lockout with countdown).
- Pending challenge expires (`expires_in`, default 300 s); on expiry close and
  tell the user to retry the download.
- Cancel returns to the previous screen with no download.
- On success the modal closes itself and the download proceeds; a toast "Access
  confirmed for <N> minutes" is shown.

### 5.14 Users (`/users`, `/users/new`, `/users/:id`) — admin

- **List**: username, email, display name, role badge, clearance badge, active
  status, MFA enrolled badge, created date. Sort by username. No pagination in
  backend → client side filter box is acceptable for small user bases; if the
  list grows, request pagination from backend (out of scope now).
- **Create** (`/users/new`): username (3–64, `[A-Za-z0-9_.-]`), email, password
  (≥12, show strength hint), role (`user` or `auditor` only; "admin" is not
  offered and backend rejects it), clearance (1–5, default 1, shown only for
  `user` role; auditors have clearance but it is meaningless — still send the
  default), display name optional.
- **Detail / edit** (`/users/:id`):
  - Edit role and/or clearance (PATCH, at least one field). Self-demotion away
    from admin → backend `409 self_demotion`; show "You cannot remove your own
    admin role."
  - Disable / Enable with confirmation. Disable warns: "Active sessions will
    stop working on their next request. Pending MFA challenges are cleared."
    Note in helper text: "Re-enabling may restore unexpired sessions; revoke
    sessions as well if this account was compromised."
  - Revoke all sessions (confirmation, destructive).
  - Reset password: admin enters a new password (≥12); backend revokes sessions
    and clears lockout. Show the new password to the admin once? **Decision
    needed**: backend does not return it; admin must communicate it out of band.
    Default: admin types it, confirms, and is told "Share this password with the
    user through a secure channel. It will not be shown again."
  - Reset MFA: clears TOTP, revokes sessions, deletes challenges. Confirmation
    warns the user must re-enroll on next login.
  - Cannot disable or demote self (backend enforces; UI disables those buttons
    on own row).
- Admins have **no** document or audit navigation. Any attempt to reach those
  routes is redirected.

Acceptance:
- AC-A1: Creating a user with role `admin` is impossible from the UI; backend
  `422` is handled if attempted via API.
- AC-A2: Changing a user's clearance takes effect on their next request; the UI
  shows a toast "Changes apply immediately."
- AC-A3: Disable → user cannot log in; enable → can log in (subject to MFA).
- AC-A4: Every admin action appears in the audit log (auditor can verify).

### 5.15 Audit log (`/audit`) — auditor

The auditor's primary screen. Read only, filterable, cursor paginated.

- **Filter bar**: actor username, action (free text with datalist of known
  actions), outcome (All / Allowed / Denied), target type, target type + id
  pair, occurred after, occurred before (datetime pickers, timezone aware).
  "Reset filters" button. Filters are reflected in the URL.
- **Table**: Seq, Occurred at, Actor (username, role), Action, Outcome badge
  (Allowed = neutral/green, Denied = red), Target type/id, Details (expandable
  JSON), Prev hash (truncated, copy on click), Hash (truncated, copy on click).
- **Pagination**: "Load more" appends next page using `next_cursor`; "Load more"
  is hidden when `next_cursor` is null. No page numbers (cursor based).
- **Row expand**: pretty printed `details` JSON; copy button for `hash`.
- **Export** (`/audit/export` or button on `/audit`): dialog with format
  (CSV / JSONL), same filters applied, start download. On completion check the
  `X-Export-Truncated` header; if true show "Export was capped at the maximum
  rows; narrow your filters for a complete file." The export itself is audited.
- **Verify chain** (`/audit/verify` or button): runs verification, shows a
  prominent result card:
  - Valid: "Audit chain verified. <N> entries checked. Head hash <truncated>."
  - Invalid: red banner "AUDIT CHAIN TAMPERED" listing `bad_seq_numbers`, head
    hash, checked count. This is the product's core promise; make it
    unmissable. Offer "Export evidence" (JSON) prefilled with the result.
- Rate limit 30/min on entries and export/verify: debounce filter changes
  (apply on "Apply" click or 500 ms debounce), show backoff message on `429`.

Acceptance:
- AC-R1: Auditor sees only audit data; any document or user endpoint returns
  `403` and the UI never offers those routes.
- AC-R2: Filtering by outcome=Denied shows only denied rows; combined filters
  compose.
- AC-R3: Cursor paging loads all entries without duplicates or gaps.
- AC-R4: Export downloads a file; truncated flag is surfaced.
- AC-R5: Verify on an untampered chain shows valid; the UI layout reserves the
  tamper banner style so it is obvious when it appears.

### 5.16 Alerts (`/alerts`) — admin and auditor

- Filter bar: state (Open / Acknowledged / All), alert type (Denied access,
  Sensitive read, Privilege change, Chain tamper), actor username, created
  after/before, cursor paging with "Load more".
- Default view: `state=open`, sorted newest first.
- Badge count on the nav bell = open alerts; poll `GET /v1/alerts?state=open`
  with `limit=1` every 60 s while the app is visible, and once on focus. Pause
  when the tab is hidden. This is the only polling in the app.
- Row: type badge, summary (human readable), actor username, created at,
  audit seq (link to `/audit?cursor=<seq>` for auditors; admins see seq as
  text), acknowledge button.
- **Acknowledge**: confirmation not required (reversible in spirit, but backend
  is final); on success row moves to acknowledged state. `409` already
  acknowledged → refresh row. `403` cannot acknowledge own alert → hide the
  button for rows where `actor_username` equals current user.
- Empty state: "No open alerts." (This is the desired steady state.)

Acceptance:
- AC-L1: A denied document read by an officer produces an alert visible to
  admin and auditor within one poll cycle.
- AC-L2: A Top Secret content download produces a `sensitive_read` alert.
- AC-L3: Admin privilege change produces a `privilege_change` alert.
- AC-L4: Failed chain verification produces a `chain_tamper` alert.
- AC-L5: Acknowledge removes from open count; own alerts cannot be acknowledged.

### 5.17 Profile (`/profile`) — all roles

- Read only display of own `UserProfile`: username, email, display name, role,
  clearance (with label), MFA enrolled status, account created.
- Actions: Change password is **not** available (no self-service endpoint;
  admins reset). Show helper text: "Contact an administrator to reset your
  password."
- MFA status: if enrolled, "Two-factor authentication is enabled." with no
  disable option (only admins can reset MFA). If not enrolled, a banner "Set up
  two-factor authentication" linking to `/mfa/enroll`.
- Log out button.

## 6. Cross-cutting behavior

### 6.1 Error handling

Central API client with:

- `credentials: 'include'` on every request.
- JSON by default; `FormData` for uploads; blob handling for `/content` and
  `/audit/export`.
- Typed error: `{ status, detail }` where `detail` may be string or object.
- Global interceptors:
  - `401` → clear profile, route to `/login` (except on auth screens where the
    form shows inline error).
  - `403 "mfa enrollment required"` → `/mfa/enroll`.
  - `429` with `reason: "locked"` → lockout UI with countdown.
  - `429` rate limit → backoff message, no auto retry.
  - `413`/`415` on upload → inline on the upload form.
  - `422` → map Pydantic `loc` to form fields; for list endpoints show generic
    "Invalid request".
  - `500 "integrity check failed"` → severe toast "Stored file integrity check
    failed. Contact an administrator." Do not retry.
- Every screen has loading, empty, and error states. No screen may white-screen
  on an API error.

### 6.2 Classification badge component

Single source of truth for label + color. Used in Vault, Search, Document
detail, Versions, Folders, Users, Audit details (where classification appears
in `details`). Never render a raw integer without the label.

### 6.3 Role and clearance gating helper

`can(role, capability)` and `clearanceAtLeast(n)` helpers used by nav and
action visibility. Documented in code so `/check review` can verify the mapping
matches §2 and §4.2.

### 6.4 Audit-aware UX copy

- Denied actions show "You do not have access to this." Not "Forbidden", not
  "Clearance too low", not "Ask your admin".
- Successful sensitive actions (Secret/Top Secret download) show "Download
  recorded in the audit log." in a subtle toast. This reinforces the product's
  promise without being noisy.
- Admin actions on users show "This action is recorded in the audit log."

### 6.5 Accessibility

- All forms labeled; errors associated with fields via `aria-describedby`.
- Color is never the only signal for classification or outcome; badges include
  text.
- Keyboard navigable tables and dialogs; focus trapped in modals.
- Contrast meets WCAG AA for the classification palette.

### 6.6 Responsive

Desktop-first (this is an internal tool), but usable at 1280 px and down.
Tables may horizontally scroll on narrow screens; modals fit within viewport.

### 6.7 Performance

- Vault and Search paginate server side; never fetch all documents.
- Audit log appends pages; never loads the whole chain.
- Debounce search input and user lookup.
- No frontend caching of document lists across mutations; invalidate on
  upload/version/delete/share/folder change.

## 7. Non-functional requirements

| Area | Requirement |
| --- | --- |
| Security | No tokens in web storage; CSP disallows inline scripts; no third-party analytics or error reporters that would leak document titles; `Referrer-Policy: no-referrer` on document routes so titles do not leak via referer |
| Privacy | Document titles and usernames are sensitive; never log them to console in production builds; audit details may contain titles? (verify; if so, same rule) |
| Auditability | Every user action that maps to a backend endpoint is audited server side; the UI does not need to add client side audit but must not suppress backend audit |
| Availability | Backend `/readyz` checked on app load; if down show "Service unavailable" splash with retry |
| Browser support | Last two versions of Chrome, Edge, Firefox, Safari |
| Internationalization | English only for this pass; all user-facing strings in one module for future extraction |
| Testing | Component tests for policy gating helpers, step-up flow state machine, and error interceptor; E2E smoke for login → MFA → vault → download on demo seed data |

## 8. Out of scope (this pass)

- Real-time notifications (WebSocket/SSE). Alerts poll every 60 s.
- Self-service password change.
- Document preview for Office formats (only PDF/images/text/markdown preview;
  others download).
- Bulk operations (multi-select upload, bulk delete, bulk share).
- Document comments, tags, or metadata editing.
- Mobile app or offline mode.
- Admin creation of admins (CLI only).
- Any change to backend policy, classification rules, or audit format.

## 9. Open decisions for `/architect`

These are product-level questions the design step should resolve before
`/develop`:

1. **Stack confirmation**: scope.md names "React TypeScript Vite Tailwind held
   for the later UI scope". Confirm and pin versions; decide state management
   (React Query vs SWR vs hand-rolled), routing (React Router), form library
   (React Hook Form + Zod vs plain), and component library (shadcn/ui vs
   Headless UI vs custom). Recommendation: React 18+, Vite, TypeScript strict,
   Tailwind, React Router, TanStack Query, React Hook Form + Zod, shadcn/ui.
2. **Classification color palette**: final hues and contrast ratios.
3. **Vault default sort**: backend orders by `updated_at` desc; confirm this is
   the product default or whether "Title A–Z" should be offered as a client
   side sort within the page only (server has no sort param).
4. **Preview scope**: which MIME types get inline preview vs forced download.
   Recommendation: preview `application/pdf`, `image/*` allowlisted, `text/*`;
   download everything else.
5. **Alerts for officers**: confirm whether `user` role can call `/v1/alerts`;
   if not, hide nav and bell for officers.
6. **Audit details rendering**: `details` is arbitrary JSON; decide a safe
   pretty-printer that never executes or renders HTML.
7. **Step-up grant storage**: in-memory only (lost on reload → re-prompt) vs
   `sessionStorage` (survives reload, still tab scoped). Recommendation:
   in-memory; re-prompting after reload is acceptable and safer.
8. **Password reset UX for admin**: whether to add a "show once" reveal (backend
   does not support; would require admin to retype) or the typed-once model
   above.
9. **Folder classification helper copy**: final wording.
10. **Demo mode**: whether the frontend ships a "Load demo data" button in dev
    that calls `seed-demo` via a backend endpoint (does not exist) or relies on
    the CLI. Recommendation: CLI only; document in README.

## 10. Acceptance criteria (product level)

The frontend pass is done when, against the demo seed (`uv run python -m app
seed-demo` + `docker compose up`):

- AC-P1: `demo-officer-low` (clearance 3) logs in, enrolls MFA if needed,
  completes MFA challenge, lands on Vault, sees own + cleared + shared
  documents, downloads a Confidential document without step up, downloads a
  Secret shared document with one step up prompt, searches and finds a shared
  document above clearance, creates a folder, uploads a PDF, adds a version,
  shares with `demo-officer-mid`, and the mid officer sees it under Shared with
  me.
- AC-P2: `demo-admin` logs in, sees Users and Alerts only, creates a user,
  changes a clearance, disables and re-enables an account, resets MFA, and
  every action is visible to the auditor.
- AC-P3: `demo-auditor` logs in, sees Audit log and Alerts only, filters by
  denied outcomes, pages through entries, exports CSV, runs verify and sees
  "valid", and cannot reach any document or user screen.
- AC-P4: Session expiry mid-use routes to login with a toast; MFA enrollment
  gate blocks all other screens until complete; lockout shows countdown; no
  token appears in `localStorage`/`sessionStorage`/cookies readable by JS.
- AC-P5: `/check verify` drives the running UI (or API + DOM assertions) for
  AC-P1 through AC-P4 and records evidence in `docs/specs/<frontend-spec>/verify.md`.

## 11. Suggested spec decomposition

Following the project's tracer-bullet approach, build the frontend in thin
end-to-end slices, each one a real path through the UI:

1. **Auth shell**: login, MFA challenge, MFA enroll, logout, `/me` bootstrap,
   role-based nav skeleton, error interceptor. Proves the pipe.
2. **Officer vault loop**: vault list, document detail, download (incl. step
   up), upload, delete. The heart.
3. **Versions, folders, shares**: version list/restore, folder CRUD and filing,
   share panel and shared-with-me.
4. **Search**.
5. **Admin users + alerts**.
6. **Auditor audit log + export + verify + alerts polish**.
7. **Hardening**: accessibility pass, responsive, performance, demo walkthrough
   doc.

Each slice gets `/architect` (where a decision is owed), `/develop`, `/check
verify`, `/test`, `/check review`, `/document` per the project workflow.
