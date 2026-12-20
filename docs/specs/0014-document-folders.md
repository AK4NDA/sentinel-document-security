# 0014. Document folders

**Date**: 2026-12-19
**Status**: Implemented

## Summary

Users get personal folders for organizing their documents, where each folder carries its own classification level like a compartment. A folder's level gates browsing its contents but never gates the documents themselves: document access stays governed by classification, ownership, and shares exactly as today. Folders are flat, private to their owner, and every create, rename, relevel, delete, and filing action lands in the audit log.

## Context

The vault today is a flat list: documents carry a classification pinned to their uploader's clearance, reads are filtered by clearance plus shares, and there is no way to group documents by topic or compartment. The frontend prototype the team is designing against presents an OS desktop metaphor built on named folders with locked states, so the product direction assumes folders exist.

Several forces shaped the design. First, the strict no write down rule decided in the scope means classification can never be chosen freely; folders needed a rule for how their level is set that respects it. Second, the system's core promise is that nothing above a user's clearance is ever revealed to exist, which applies to folder names and contents as much as to documents. Third, shares already let a grantee read a document above their clearance; if folders gated document access, a share inside a high folder would become a confusing exception. Fourth, admins and auditors deliberately cannot touch documents, so folders inherit the same role boundary: only the `user` role manages them.

The cost of not deciding is that the browse and frontend work would each invent their own grouping story, and the first one to ship would harden into the de facto model.

## Requirements

**User stories**:
- As a user, I want to create folders and file my documents into them so that I can organize my vault by topic or compartment.
- As a user, I want each folder to carry a classification level so that sensitive folder names and contents stay gated by my clearance.
- As a security officer, I want every folder and filing action recorded in the audit log so that reorganization of the vault is accountable.

**Acceptance criteria** (the contract, each criterion is IDed and independently checkable):

- **AC-1**: `POST /v1/folders` creates a folder owned by the caller with a required `name` (trimmed, 1 to 200 chars) and `classification` (1 to 5). `classification` greater than the caller's clearance returns 403 and is audited. Folder names are unique per owner case insensitively; a duplicate returns 409.
- **AC-2**: `GET /v1/folders` returns only the caller's own folders at every classification level (the owner always sees their folder shells), each with `id`, `name`, `classification`, `created_at`, `updated_at`, and a `document_count` counting only documents in that folder the caller can read. `name_lower` is never exposed in any response. Admin and auditor roles receive the standard role denial.
- **AC-3**: `GET /v1/folders/{id}` returns the folder detail to its owner; any other caller, and any nonexistent id, receives 404 so folder existence is never revealed. Admin and auditor roles receive the role denial.
- **AC-4**: `PATCH /v1/folders/{id}` accepts optional `name` and `classification`. Renaming is allowed at any time by the owner. Changing `classification` is allowed in both directions but the new value must be less than or equal to the caller's clearance, else 403 audited. Both changes in one call are applied atomically and audited with before and after values. Concurrent renames racing the unique constraint resolve as 409 for the loser.
- **AC-5**: `DELETE /v1/folders/{id}` removes an empty folder owned by the caller and audits it. The non empty check and the delete run in one transaction; if any document references the folder (counted across all classifications, not only readable ones) the delete returns 409 and is audited as denied. The `ON DELETE RESTRICT` foreign key is the authoritative backstop: a constraint violation under race also surfaces as 409.
- **AC-6**: `GET /v1/folders/{id}/documents` returns documents in the folder that the caller can read under existing document read rules, paginated with the same `offset`/`limit` style as `GET /v1/documents`. When `folder.classification` exceeds the caller's clearance the endpoint returns 403, audits `folder.access`, and the owner is subject to the same rule for contents. Non owners and nonexistent ids receive 404.
- **AC-7**: `POST /v1/documents` (upload) accepts an optional `folder_id`. The folder must exist, be owned by the actor, and have `classification` less than or equal to the actor's clearance; a nonexistent or foreign folder returns 404, a folder above the actor's clearance returns 403, and each denial is audited. The document's own classification remains pinned to the actor's clearance, unchanged by the folder.
- **AC-8**: `PATCH /v1/documents/{id}` accepts an optional `folder_id` (uuid to file or move, explicit null to unfile). The same preconditions as a document edit apply: the actor must own the document and have clearance covering its current classification. The same folder rules as AC-7 then apply to the target. Filing never creates a new `document_version`; it only updates `documents.folder_id`. Every file, move, and unfile appends a `document.move` audit entry with from and to folder ids.
- **AC-9**: `GET /v1/documents` accepts an optional `folder_id` query filter where a uuid scopes to that folder and the literal `none` scopes to unfiled documents; the filter is an additional WHERE clause on the existing owner scoped query and composes with existing filters. Document responses include `folder_id` (null when unfiled) and never include `folder_name`; clients resolve names via `GET /v1/folders`. Documents above the caller's clearance never appear regardless of filter. Share responses never include folder identity.
- **AC-10**: Folder membership never restricts document access outside the folder listing: vault browse, search, direct reads, downloads, version history, and shares behave exactly as before this feature. A document inside a high classification folder remains readable by anyone whose clearance and shares already permit it.
- **AC-11**: Folder names are stored with a lowercased `name_lower` column and a unique constraint on `(owner_id, name_lower)` so case insensitive uniqueness holds at the database level on both SQLite and Postgres.
- **AC-12**: `document_versions` are untouched: a document keeps its current `folder_id` across edits, restores, and new versions, since filing lives on `documents`, not on versions. Deleting a document removes the row, so its `folder_id` reference disappears with it; folder contents counts and the non empty guard only ever see live documents.

## Options considered

### Option 1: Folders as labels only

Folders are organizational labels with no classification and no access rules; access stays purely per document.

**Pros**:
- Simplest possible model, no new policy surface
- Maximum filing flexibility

**Cons**:
- Folder names leak sensitive topics to every user who can list folders
- Contradicts the prototype's locked folder states and the product's compartment feel

### Option 2: Folder gates document access

A document inside a folder is only reachable by users cleared for the folder level, and shares cannot pierce the folder gate.

**Pros**:
- Strongest compartmenting; folder level becomes a real second barrier

**Cons**:
- Reintroduces folder versus document classification coupling the strict write rule was designed to avoid
- Breaks the share model: a grantee would need folder clearance too, contradicting the decided share semantics
- Every read path (browse, search, versions, download) needs folder joins and new denial branches

### Option 3: Hybrid (chosen)

Folders carry a classification level that gates browsing the folder's contents and reveals the folder shell only to its owner, while document access everywhere else stays governed by the existing clearance, ownership, and share rules.

**Pros**:
- Preserves compartment semantics for names and folder browsing without touching document policy
- Shares, search, and browse need no new denial logic
- Matches the prototype's locked folder UX

**Cons**:
- A document classified below its folder's level is still reachable via browse or share, which can surprise users who expect the folder to hide it
- Folder level is only meaningful inside the folder view, so its protective value is narrower than Option 2

## Decision

**Chosen option**: Option 3: Hybrid

Folders are personal, flat, owner managed compartments with their own classification level that gates listing their contents; document access is unchanged everywhere else.

**Implementation skills**: `fastapi` (`fastapi/fastapi`, `.agents/skills/fastapi/`) · `sqlalchemy` (`TerminalSkills/skills`, `.agents/skills/sqlalchemy/`) · `alembic` (`TerminalSkills/skills`, `.agents/skills/alembic/`) · `pydantic` (`pydantic/skills`, `.agents/skills/pydantic/`)

## Rationale

The design conversation settled the load bearing questions one at a time. Personal flat folders won over a shared org tree because the existing model is owner centric and a shared tree would need a second permission system on top of shares. The hybrid won over label only folders because folder names in a classified vault are themselves sensitive, and over folder gates documents because that option breaks the share semantics the vault already shipped and forces folder joins into every read path. The owner always seeing their own folder shells, while contents still require clearance, prevents the dead end where an admin lowering a user's clearance would lock them out of their own folders with no way to relevel or delete them.

The one subtlety worth stating plainly: because folder membership never gates document access, the folder level is a browsing control, not a confidentiality boundary for the documents inside. That is deliberate. Document classification remains the single authority on who may read bytes; the folder level only decides who may open the compartment view. Users who want a document hidden from lower clearance users must classify the document accordingly, which is exactly the rule the system already enforces.

## Feature design

**Data model sketch**:

`folders` (new table):
- `id` uuid primary key
- `owner_id` uuid FK to `users.id` ondelete RESTRICT, indexed
- `name` String(200), required
- `name_lower` String(200), required, stores `name.lower()` at write time
- `classification` Integer, required, check constraint `classification BETWEEN 1 AND 5` matching `document_versions`
- `created_at`, `updated_at` timestamps per `app/models/common.py` helpers
- Unique constraint `(owner_id, name_lower)`

`documents` (altered):
- `folder_id` uuid FK to `folders.id` ondelete RESTRICT, nullable, indexed
- Invariant enforced in the service layer: `folder.owner_id == document.owner_id`

No changes to `document_versions`, `document_shares`, sessions, MFA, or audit tables.

**State transitions** (if applicable):

None. Folders have no lifecycle beyond existence; documents keep their existing lifecycle.

**API surface**:

| Endpoint | Method | Key inputs | Key outputs | Auth | Key errors |
|---|---|---|---|---|---|
| /v1/folders | GET | none | folders[] with document_count | user role | 403 role denial |
| /v1/folders | POST | name:str (req), classification:int (req) | folder | user role | 403 above clearance, 409 dup name, 422 invalid |
| /v1/folders/{id} | GET | none | folder | user role, owner only | 404 non owner or missing, 403 role denial |
| /v1/folders/{id} | PATCH | name:str (opt), classification:int (opt) | folder | user role, owner only | 403 relevel above clearance, 404 non owner, 409 dup name |
| /v1/folders/{id} | DELETE | none | 204 | user role, owner only | 409 non empty, 404 non owner |
| /v1/folders/{id}/documents | GET | offset, limit | documents[] | user role, owner only, clearance >= folder level | 403 insufficient clearance (audited), 404 non owner |
| /v1/documents | POST (upload) | file, title, folder_id:uuid (opt) | document meta | user role | 403 folder above clearance, 404 missing or foreign folder |
| /v1/documents/{id} | PATCH | folder_id:uuid or null (opt) | document meta | user role, owner only, doc writable | 403 folder above clearance or doc not writable, 404 folder/doc |
| /v1/documents | GET | folder_id:uuid or "none" (opt), existing filters | documents[] | user role | unchanged |

All new endpoints sit behind the same session auth dependency and the standard authenticated rate limit as the existing document routes; no new rate limit settings are introduced.

**Value sourcing** (every value each action produces, computes, or displays names where it comes from):

| Action | Value produced / displayed | Source |
|---|---|---|
| create folder | name, classification, owner_id, name_lower | request body; owner_id and name_lower derived (owner from session, lowercased copy of name) |
| list folders | document_count per folder | derived: COUNT of documents in folder readable by caller (document.classification <= caller.clearance) |
| folder contents list | documents[] | existing document read rules scoped by folder_id column |
| upload into folder | folder_id on document | request param, validated against folders table |
| move/unfile document | from_folder_id, to_folder_id in audit details | document.folder_id before and after the update |
| denied folder contents | denial outcome | derived: folder.classification > caller.clearance |

**Key invariants**:

- `folders.owner_id` always equals the creating user; folders are never reassigned.
- `documents.folder_id` references only a folder owned by `documents.owner_id`.
- `folders.classification` at creation and on relevel is always <= the acting user's clearance.
- A folder with `classification` above a user's clearance still appears in that user's folder list if they own it, but its contents endpoint denies and audits.
- Folder membership never widens or narrows document access outside `GET /v1/folders/{id}/documents` and the `folder_id` list filter.
- Every folder and filing mutation and every denied contents attempt appends to the audit log inside the same transaction.

**Security model**:

Only the `user` role touches folders, same gate as documents (`can_access_documents`). Folder reads are owner only; there is no share or admin path to folders, matching the rule that admins and auditors cannot touch documents. Folder names above a user's clearance are not hidden from the owner (they named them), but contents require clearance for everyone including the owner. Deny by default applies to every new endpoint.

Audit actions added, each appended inside the same transaction as the mutation or denial, with `details` payloads:
- `folder.create`: `{"name": ..., "classification": ...}`
- `folder.update`: `{"name": {"from": ..., "to": ...}, "classification": {"from": ..., "to": ...}}` including only changed fields
- `folder.delete`: `{"name": ..., "classification": ...}`
- `folder.access`: denial details `{"reason": "insufficient_clearance", "folder_classification": ..., "clearance": ...}`
- `document.move`: `{"from_folder_id": ..., "to_folder_id": ...}` (either may be null for unfiled)

Filing a document into a folder above the actor's clearance is a policy denial, audited like other document denials.

**Configuration required**:

None. No new environment variables, secrets, or third party services.

**Critical test scenarios** (each maps to an acceptance criterion in ## Requirements):

- Happy path: create folder, upload document with `folder_id`, list folder contents, see the document; verifies **AC-1, AC-6, AC-7**
- Failure case: delete a folder containing a document the caller cannot read still returns 409; verifies **AC-5**
- Auth/permission: level 3 user creates a level 4 folder gets denial; level 3 owner opens contents of own level 4 folder gets audited denial while the folder shell still lists; verifies **AC-1, AC-6**
- Edge: owner relevels a folder from 4 down to 2 and the contents endpoint immediately applies the new gate on the next request; verifies **AC-4, AC-6**
- Regression: document inside a level 5 folder remains downloadable by a level 5 grantee via share and searchable/listable per existing rules with no folder identity leaked; verifies **AC-9, AC-10**

## Build plan

Tracer Bullet ordering: stand up the thinnest real slice through every layer first (migration, folder create, file a document on upload, list contents), then thicken each behavior.

1. Migration plus `Folder` model and `documents.folder_id` column per the data model sketch, satisfies **AC-11, AC-12**
2. Folder service, schemas, and routes for create, list, and get with owner scoping, role gate, uniqueness, and audit, satisfies **AC-1, AC-2, AC-3**
3. Upload accepts `folder_id` with ownership and clearance validation plus `document.move` style audit on create, satisfies **AC-7**
4. `GET /v1/folders/{id}/documents` with clearance gate, non owner 404, pagination, and `folder.access` denial audit, satisfies **AC-6**
5. `PATCH /v1/documents/{id}` folder move and unfile with audit, satisfies **AC-8**
6. `PATCH` and `DELETE` folder endpoints with relevel cap, atomic rename plus relevel, non empty guard counting all documents, satisfies **AC-4, AC-5**
7. `folder_id` filter on `GET /v1/documents`, `folder_id`/`folder_name` on document responses, share response scrub check, satisfies **AC-9, AC-10**
8. Full pytest suite on in memory SQLite covering every AC including audit entries and chain integrity, satisfies all ACs

## Consequences

**Positive**:
- Users get real organization for the vault, matching the frontend prototype's folder UX
- Folder names and compartment browsing gain a clearance gate without touching the proven document policy
- The audit log gains a complete trail of vault reorganization

**Negative / tradeoffs**:
- A document classified below its folder's level remains reachable via browse, search, and shares; users must learn that folder level is a browsing control, not a confidentiality boundary
- Folder level adds a second clearance concept users must reason about alongside document classification
- `document.move` becomes a new audit action the alert classifier and auditors must learn

**Neutral**:
- One Alembic migration adds a table and a nullable column; existing documents land unfiled with no data migration
- `name_lower` duplication is the portable way to get case insensitive uniqueness across SQLite and Postgres
- Trash, nested folders, shared folders, and admin folder visibility are all deliberately out of scope and would be separate specs if wanted

## Follow-up

- [ ] Enroll a scope row for document folders under the vault pivot so /develop and /check have a feature to track; adjacent to scope item 16 vault browse and discovery
- [ ] Frontend: folder tree navigation, locked folder states, and filing UI can now be built against this API; the prototype's auth code bypass and classification picker remain invalid and must not ship
- [ ] Consider whether `folder.access` denials and bulk relevel events deserve alert classifier rules once alert coverage is revisited
- [ ] If folders later become shared or nested, this spec's invariants (personal ownership, flat structure, owner always sees shells) are the assumptions a future spec must explicitly relax
