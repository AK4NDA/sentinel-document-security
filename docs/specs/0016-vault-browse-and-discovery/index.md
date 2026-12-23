# 0016. Vault browse and discovery

**Date**: 2026-12-23
**Status**: Accepted

## Summary

Users get one browse surface that lists every document they are allowed to read: their own uploads, documents at or below their clearance regardless of owner, and documents shared to them even above their clearance. It is a new `GET /v1/vault` endpoint with filters, pagination, and owner names on each row, and search is widened so shared documents above clearance become findable too. No new tables; the browse set is computed by the same rule direct reads already enforce.

## Requirements

**User stories**:
- As an officer, I want to browse every document I may read across all owners so that I can discover vault content without knowing ids or titles in advance.
- As an officer, I want each browse row to show the owner name and why I can see the document so that I can judge trust before opening it.
- As an officer, I want to filter by classification and owner and page through large result sets so that the vault stays usable as it grows.
- As an auditor, I want every browse call recorded in the hash chained audit log so that vault wide reads are attributable.

**Acceptance criteria** (the contract, each criterion is IDed and independently checkable):
- **AC-1**: `GET /v1/vault` returns every document the caller may read: each document whose current version classification is at or below the caller's clearance (any owner, including the caller's own) unioned with every document holding an active `document_shares` row for the caller, with no duplicates, for `user` role callers only. An owned document whose classification rises above a lowered clearance is excluded exactly as a direct read would deny it.
- **AC-2**: each browse row carries `id`, `title`, `description`, `owner_id`, `owner_username`, `classification`, `is_owner`, `access` (`own`, `shared`, or `clearance`), `folder_id` (populated only for the caller's own documents, null otherwise), `created_at`, and `updated_at`.
- **AC-3**: `access` is `own` for the caller's documents; for others' documents it is `shared` when an active share exists and the caller's clearance is below the classification, and `clearance` when the caller's clearance alone admits the read.
- **AC-4**: `GET /v1/vault` accepts `classification` (exact level 1 to 5), `owner` (case insensitive username match; unknown username yields an empty page, not an error), `limit` (default 50, max 200), and `offset` (default 0); invalid values return 422.
- **AC-5**: results order by `updated_at` descending with `id` as tiebreak, and the response envelope is `{documents, total, limit, offset}` where `total` counts all matches before pagination; an offset past the end returns an empty `documents` array with the real `total`.
- **AC-6**: documents above the caller's clearance with no active share never appear, even when filters are supplied; a revoked share or deleted document disappears on the next call because visibility is evaluated fresh per request.
- **AC-7**: every browse call appends exactly one `document.browse` allowed audit row whose `details` are `{"classification": int|null, "owner": str|null, "total": int}` (null for filters not supplied), inside the same transaction pattern used by `document.list` and `document.search`; callers who have not completed MFA enrollment get the standard enrollment gate denial audited as `document.browse`, `admin` and `auditor` callers receive an audited 403 under `document.browse`, and unauthenticated callers receive 401.
- **AC-8**: `GET /v1/documents/search` candidates include documents shared to the caller above their clearance, so search and browse cover the same readable set; documents above clearance with no share remain unsearchable. Search audit details stay `{"q", "total"}` unchanged; access basis is reported by browse rows, not search.
- **AC-9**: `GET /v1/shares/mine` is unchanged and continues to list only documents shared to the caller.

## Decision

**Chosen option**: Option 3: Dedicated `GET /v1/vault` endpoint plus search unification.

`GET /v1/vault` returns the caller's full readable set with vault context fields, and `GET /v1/documents/search` is widened to include share admitted documents so browse and search agree on what is visible.

**Implementation skills**: `fastapi` (`fastapi/fastapi`, `.agents/skills/fastapi/`) · `sqlalchemy` (`TerminalSkills/skills`, `.agents/skills/sqlalchemy/`) · `pydantic` (`pydantic/skills`, `.agents/skills/pydantic/`)

## Feature design

**Data model sketch**:
No new tables and no migration. The browse read joins existing tables only:

- `documents`: `id` (PK), `title`, `description`, `owner_id` (FK `users.id`), `current_version_id`, `folder_id` (FK `folders.id`, nullable), `created_at`, `updated_at`.
- `document_versions` (via `documents.current_version_id`): `classification` (int 1 to 5), used for the clearance predicate and the `classification` filter.
- `document_shares`: active row defined as `document_id = documents.id AND user_id = actor.id AND revoked_at IS NULL`; feeds the share union arm, the `access = shared` derivation, and the search widening.
- `users` (via `documents.owner_id`): `username`, projected as `owner_username`.

**State transitions** (if applicable):
None; this is a read only feature. Visibility is derived per request from live rows, so share revocation, document deletion, and privilege changes take effect on the next call.

**API surface**:
| Endpoint | Method | Key inputs | Key outputs | Auth | Key errors |
|---|---|---|---|---|---|
| /v1/vault | GET | classification:int 1-5 (opt, exact), owner:str (opt, username), limit:int (opt, default 50, max 200), offset:int (opt, default 0) | `{documents: VaultDocument[], total, limit, offset}` | officer (`user` role, MFA enrolled per existing gate) | 401 unauthenticated, 403 audited for admin/auditor, 422 invalid params |

`VaultDocument` fields: `id`, `title`, `description`, `owner_id`, `owner_username`, `classification`, `is_owner`, `access` (`own` | `shared` | `clearance`), `folder_id` (own documents only, else null), `created_at`, `updated_at`.

**Value sourcing** (every value each action produces, computes, or displays names where it comes from; a required value with no named source is an undecided input, resolve it before this spec is done, do NOT leave the build to invent it):
| Action | Value produced / displayed | Source |
|---|---|---|
| GET /v1/vault | visible document set | `documents` join `document_versions` on `current_version_id` where `version.classification <= actor.clearance` OR `EXISTS` active `document_shares` row for actor; no separate owner arm, so browse equals the `_readable_document` admit set exactly (an own document above a lowered clearance is hidden, matching read denial) |
| GET /v1/vault | `owner_username` | `users.username` joined on `documents.owner_id` |
| GET /v1/vault | `is_owner` | derived: `documents.owner_id == actor.id` |
| GET /v1/vault | `access` | derived: `own` when `is_owner`; else `shared` when an active share exists and `actor.clearance < version.classification`; else `clearance` (mirrors the `via_share` rule in `_share_audit_details`, which only marks share when clearance alone fails) |
| GET /v1/vault | `folder_id` | `documents.folder_id` when `is_owner`, else null (same scrub rule as `to_meta`) |
| GET /v1/vault | `classification` | `document_versions.classification` of the current version |
| GET /v1/vault | `total`, page slice | `COUNT(*)` and `LIMIT`/`OFFSET` over the same WHERE clause, ordered `updated_at` DESC, `id` |
| GET /v1/vault | audit `document.browse` details | `{"classification": <int or null>, "owner": <username or null>, "total": <int>}`; actor snapshot via `audit.actor_kwargs` |
| GET /v1/vault | `owner` filter resolution | input username resolved case insensitively against `users.username` to a user id first (single indexed lookup), then `documents.owner_id` filtered to it; no match yields an empty page |
| GET /v1/documents/search | candidate set | existing clearance predicate widened to `DocumentVersion.classification <= actor.clearance OR EXISTS (SELECT 1 FROM document_shares WHERE document_shares.document_id = documents.id AND document_shares.user_id = actor.id AND document_shares.revoked_at IS NULL)` |

**Key invariants**:
- The browse result set equals the set `_readable_document` would admit for each row: no document above clearance without an active share ever appears in browse or search. Documents with no current version are excluded by the join, matching read denial.
- `access` is consistent with read audit semantics: `shared` is reported only when the share is what admits the read; a document reachable by both clearance and share reports `clearance`.
- Pagination happens in SQL (`WHERE`, `COUNT`, `LIMIT`, `OFFSET`); the service never materializes the full readable set to slice it in memory.
- Every call writes exactly one `document.browse` audit row; routine listing calls never write per document rows.

**Security model**:
- Caller must be the `user` role with completed MFA enrollment, through the same dependency chain as other document endpoints; `admin` and `auditor` get an audited 403 under `document.browse`, unauthenticated callers get 401.
- No compliance scope beyond the existing classified data handling; browse reveals only metadata already reachable by direct read, and never content.
- Documents above the caller's clearance are excluded in SQL before any row reaches the response; filtering is not per document audited, matching `document.list` and `document.search` precedent.

**Configuration required**:
None; no new environment variables, credentials, or feature flags.

**Critical test scenarios** (each maps to an acceptance criterion in ## Requirements):
- Happy path: officer browses and sees own, cleared, and shared documents with correct `owner_username`, `is_owner`, and `access` values across two owners, verifies **AC-1**, **AC-2**, **AC-3**
- Filtering and paging: classification and owner filters narrow results; limit/offset/total behave and ordering is `updated_at` desc, verifies **AC-4**, **AC-5**
- Security: a document above clearance with no share is absent under every filter; revoking the share removes it on the next call, verifies **AC-6**
- Audit/auth: browse writes one `document.browse` allowed row with filters and total; admin and auditor get audited 403; anonymous gets 401, verifies **AC-7**
- Search parity: a document shared above clearance appears in search results; an unshared above clearance document does not, verifies **AC-8**
- Regression: `GET /v1/shares/mine` output is unchanged, verifies **AC-9**

## Build plan

1. [x] Add `app/schemas/vault.py` (`VaultDocument`, `VaultBrowseResponse`) and `app/services/vault.py` with a `browse` function that runs the readable set query with SQL level filters, ordering, count, and pagination and derives `is_owner`, `access`, and owner scrubbed `folder_id`, satisfies **AC-1**, **AC-2**, **AC-3**, **AC-4**, **AC-5**, **AC-6**
2. [x] Add `app/api/vault.py` with `GET /v1/vault` (prefix `/v1/vault`), the officer role gate, MFA enrollment gate entry `("GET", "/v1/vault")` mapped to `document.browse`, and the audited attempt following the `document.list`/`document.search` transact pattern, satisfies **AC-7**
3. [x] Widen `services/search.py` candidate selection with the `OR EXISTS` active share predicate so shared above clearance documents are searchable, satisfies **AC-8**
4. [x] Extend the test suite for browse happy path, filters, pagination, access derivation, audit rows, role denials, search parity, and the unchanged shares list, satisfies **AC-1** through **AC-9**

## Consequences

**Positive**:
- The vault becomes discoverable: one call returns everything the caller may read, with owner identity and access basis, matching what direct reads and (after task 3) search already permit.
- Browse and search now provably cover the same readable set, removing a real inconsistency where shared documents were readable and listed in shares but unsearchable.
- No schema change, no migration, no new configuration; the feature is a thin read slice over existing tables.

**Negative / tradeoffs**:
- The readable set rule now lives in two places (the browse query and `_readable_document`); a future policy change must update both or they drift.
- Vault wide listing makes the existing permissive read model (any cleared user reads any cleared document) visible at list scale; that is the intended vault semantic but it is a real expansion of what users routinely see.
- `owner_username` requires a join on every browse call; trivial at current scale, noted for future indexing if vaults grow large.

**Neutral**:
- `GET /v1/documents` and `GET /v1/shares/mine` are untouched; clients migrate to `/v1/vault` at their own pace.
- Search keeps its in memory token matching approach; only the candidate SQL gains the share arm, so search cost grows slightly with share count.

## Follow-up

- [ ] `/sync` should reconcile `AGENTS.md` and `app/AGENTS.md` after build: document endpoints gain a vault browse surface, search candidates include shares, and the "uploads store under UPLOAD_DIR" line is already stale from spec 0015.
- [ ] If vault listing latency becomes measurable at scale, evaluate an index on `document_shares(user_id, revoked_at)` or a materialized readable set; premature now per the no premature optimization rule.

## Rationale

Reasoning and options considered: see [rationale.md](rationale.md).
