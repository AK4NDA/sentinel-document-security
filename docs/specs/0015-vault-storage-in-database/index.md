# 0015. Vault storage in database

**Date**: 2026-12-20
**Status**: Accepted

## Summary

Document bytes move out of the filesystem and into Postgres. Today every upload is encrypted with AES-GCM and written as a file under `UPLOAD_DIR`, keyed by content hash; after this change the same ciphertext lives in a new `document_blobs` table and versions reference it by their existing `content_sha256`. Dedup is preserved exactly: one ciphertext row per unique plaintext, shared by every version and a second upload with identical content. A single pass CLI command migrates existing files, verifies each by decrypting and hashing it again, and only then deletes the file. The filesystem path, the `UPLOAD_DIR` setting, and the compose volume all go away.

## Requirements

**User stories**:
- As the system, I want document ciphertext stored in the database so that the vault has no filesystem dependency and backups cover everything in one place.
- As a maintainer, I want existing blobs migrated with per file integrity verification so that no document is lost or corrupted in the move.
- As the retention job, I want orphan collection to work on database rows so that cleanup stays correct with the new storage.

**Acceptance criteria** (the contract, each criterion is IDed and independently checkable):

- **AC-1**: One Alembic migration creates `document_blobs` (`content_sha256` String(64) primary key, `ciphertext` LargeBinary, `key_id` String, `key_version` String(64), `created_at` timezone DateTime), makes `document_versions.content_sha256` a foreign key to `document_blobs.content_sha256` with default NO ACTION delete behavior, adds an index on `document_versions.content_sha256` for reference counting, drops `document_versions.blob_path`, and upgrades and downgrades cleanly on SQLite and Postgres.
- **AC-2**: Upload, edit, and version restore seal plaintext via `asyncio.to_thread` and insert the ciphertext row inside the same business transaction as the version row; no code path reads from or writes to `UPLOAD_DIR`, sealing never blocks the event loop, and the app boots and serves document traffic with no upload directory configured.
- **AC-3**: Storing identical plaintext twice (a second upload or shared version content) results in exactly one `document_blobs` row referenced by both versions; two concurrent stores of identical content also resolve to one row without error.
- **AC-4**: Every read path that returns document bytes (`GET /v1/documents/{id}/content`, `GET /v1/documents/{id}/versions/{n}/content`, and the internal loads used by edit metadata and restore) loads ciphertext from `document_blobs`, decrypts it, and verifies `sha256(plaintext) == content_sha256`; a mismatch produces the same audited denial plus 500 integrity failure as today.
- **AC-5**: Version restore reuses the source version's blob row rather than copying ciphertext, preserving today's shared blob semantics; the restored version's `content_sha256` equals the source's.
- **AC-6**: `python -m app migrate-blobs --upload-dir PATH [--dry-run]` runs after the schema migration, collects every distinct `content_sha256` referenced by `document_versions` that has no `document_blobs` row, derives the legacy file path from the hash (`<hash[:2]>/<hash>.enc` under `--upload-dir`), and for each hash reads the file, decrypts it, and hashes the plaintext against `content_sha256` before inserting the `document_blobs` row (idempotent on PK conflict, key metadata taken from a referencing `document_versions` row) and committing per file; the source file is deleted only after its row commits. A missing file or hash mismatch is counted as failed with a reason, produces no row, and leaves any file in place. The command prints per file and summary counts and appends one `maintenance.blob_migrate` audit entry (`actor_username=system`) with details `{"files_seen", "rows_inserted", "verified", "failed", "files_deleted", "errors": {"<hash>": "<reason>"}}`; a second run reports zero remaining files.
- **AC-7**: The maintenance blob stage is rewritten to delete `document_blobs` rows that have zero referencing `document_versions` (counted across all `document_versions` rows, all classifications and version numbers, not only current; documents hard delete with cascade so versions of deleted documents are already gone and their blobs become collectable) and whose `created_at` is older than `MAINTENANCE_BLOB_MIN_AGE_SECONDS`; the audit entry, dry run behavior, per stage isolation, and idempotency of spec 0012 are preserved.
- **AC-8**: `UPLOAD_DIR` is removed from settings, `.env.example`, `docker-compose.yml`, and all code; `blob_store.py`'s filesystem implementation is deleted or fully replaced, and the full test suite passes on in memory SQLite with no filesystem blob dependency.
- **AC-9**: `migrate-blobs --dry-run` performs no writes and no deletions, and a file whose decrypted plaintext hash does not match the expected `content_sha256` is reported as failed, left in place, and never produces a `document_blobs` row.

## Decision

**Chosen option**: Option 2: Database blob table with content hash dedup

Encrypted document bytes are stored as ciphertext rows in a new `document_blobs` table keyed by the plaintext SHA-256, with `document_versions.content_sha256` promoted to the foreign key and `blob_path` dropped; a single pass verified migration command moves existing files and the filesystem storage path is removed entirely.

**Implementation skills**: `sqlalchemy` (`TerminalSkills/skills`, `.agents/skills/sqlalchemy/`) · `alembic` (`TerminalSkills/skills`, `.agents/skills/alembic/`) · `reviewing-cryptography` (`trilwu/secskills`, `.agents/skills/reviewing-cryptography/`)

## Feature design

**Data model sketch** (confirmed with the engineer):

`document_blobs` (new table):

| Column | Type | Notes |
|---|---|---|
| `content_sha256` | String(64), primary key | SHA-256 of plaintext; dedup key and FK target |
| `ciphertext` | LargeBinary | AES-GCM sealed bytes exactly as `encryption.seal` produces (nonce, tag, ciphertext) |
| `key_id` | String | which key sealed the blob; same values `document_versions` carries, copied from the encryption key constants |
| `key_version` | String(64) | key version alongside `key_id`, matching `document_versions.key_version` |
| `created_at` | DateTime(timezone=True) | row creation time (migration time for migrated rows), drives the retention min age |

`document_versions` (changed):

| Column | Change |
|---|---|
| `content_sha256` | becomes foreign key to `document_blobs.content_sha256`; values already match, no data rewrite |
| `blob_path` | dropped |
| all other columns | unchanged |

Cardinality: `document_blobs` 1 to N `document_versions`. `documents`, `document_shares`, and every other table are untouched.

**State transitions**: none; this is a storage location change with no lifecycle.

**API surface**: no REST endpoint changes. Every document route keeps its current request and response contract. New internal surfaces:

| Surface | Kind | Notes |
|---|---|---|
| `blob_store.seal` / `blob_store.ensure` / `blob_store.load` | service | `seal(plaintext)` runs `encryption.seal` via `asyncio.to_thread` outside the transaction and returns `(digest, ciphertext)`; `ensure(session, digest, ciphertext, key_id, key_version)` inserts the `document_blobs` row inside `audit.transact` with insert or reuse on PK conflict; `load(session, digest)` fetches ciphertext and decrypts via `to_thread`. `documents.py` call sites seal before `transact` and ensure inside it, keeping AES-GCM off the event loop and ciphertext atomic with the version row; `search_text` extraction, sealing, and storage on `document_versions` is unchanged |
| `python -m app migrate-blobs --upload-dir PATH [--dry-run]` | CLI | single pass migration command, follows the `cleanup` command conventions in `app/cli.py`; `--upload-dir` is required because `UPLOAD_DIR` leaves settings entirely; `--dry-run` performs all reads and verification, commits nothing, and writes no audit row |
| maintenance blob stage | service | `_cleanup_blobs` in `app/services/maintenance.py` rewritten from directory scan to zero reference row delete |

**Value sourcing**:

| Action | Value produced / displayed | Source |
|---|---|---|
| upload / edit / restore store | ciphertext bytes | `encryption.seal(plaintext)` output, written to `document_blobs.ciphertext` |
| dedup decision | whether a blob row exists | `document_blobs.content_sha256` PK lookup on the plaintext SHA-256 already computed for `content_sha256` |
| read integrity check | expected plaintext hash | `document_versions.content_sha256` column (unchanged semantics) |
| migrate-blobs verification | expected hash per file | `document_versions.content_sha256`; the legacy path is derived from it (`<hash[:2]>/<hash>.enc`) since `blob_path` is dropped |
| orphan collection candidate | blob age | `document_blobs.created_at` vs `MAINTENANCE_BLOB_MIN_AGE_SECONDS` setting (existing) |
| migrate audit totals | files seen, rows inserted, verified, failed, files deleted, per hash errors | counted inside the command, appended as `maintenance.blob_migrate` details |
| blob `key_id` / `key_version` | which key sealed the blob | new writes: the same encryption key constants written to `document_versions`; migrated rows: the values on a referencing `document_versions` row |

**Key invariants**:

- A `document_versions` row can only commit when its `content_sha256` exists in `document_blobs` (foreign key enforced, NO ACTION on delete; blob rows are never cascade deleted).
- `search_text` extraction, sealing, and storage on `document_versions` is unchanged; only blob bytes move to `document_blobs`.
- Ciphertext is never written to, read from, or returned by any filesystem path after this change.
- Identical plaintext always maps to exactly one `document_blobs` row; the primary key is the enforcement.
- Plaintext hash verification on every read is unchanged; the check compares `sha256(decrypted)` to `content_sha256`.
- A `document_blobs` row is deleted only when zero `document_versions` rows reference it.
- `migrate-blobs` deletes a source file only after the corresponding row exists and verifies; failed files stay on disk and are reported.

**Security model**:

No new principals or authorization surface: the same officer only document endpoints serve bytes, now decrypted from database ciphertext instead of files. AES-GCM with the env `MASTER_KEY` is unchanged; `key_id`/`key_version` on the blob row record which key sealed shared content so a future rotation can identify affected rows. The security posture shift is that Postgres now holds all ciphertext, so database backups, replicas, and dumps join `MASTER_KEY` as the secrets that must be protected; this is recorded as a consequence, not a new control. Denied and failed integrity reads keep their existing audited outcomes.

**Configuration required**:

- `UPLOAD_DIR`: **removed** from `app/core/config.py`, `.env.example`, and `docker-compose.yml` (the compose upload volume goes with it). `migrate-blobs` takes the directory as a required `--upload-dir` argument and reads no setting or environment fallback; after the migration run the path is needed nowhere.

**Critical test scenarios** (each maps to an acceptance criterion in ## Requirements):

- Happy path: upload a document, download it, confirm bytes round trip and exactly one `document_blobs` row exists, verifies **AC-2**, **AC-3**
- Dedup: upload identical content twice and restore a version; assert one blob row shared by all referencing versions, verifies **AC-3**, **AC-5**
- Failure case: tamper a `document_blobs.ciphertext` row in the test DB and confirm download returns the audited integrity failure, verifies **AC-4**
- Migration: seed versions plus blob files, run `migrate-blobs`, assert rows exist, files deleted, hashes verified, second run does nothing, `--dry-run` writes nothing, verifies **AC-6**, **AC-9**
- Retention: delete a document, run the cleanup dry run then real run, assert the unreferenced blob row is collected while referenced ones survive, verifies **AC-7**

## Build plan

Reasoned as Tracer Bullet slices: the thinnest end to end path (one upload, one download through the database) is proven before the migration command and cleanup rewrite thicken it.

1. Alembic migration creating `document_blobs`, adding the `content_sha256` foreign key (NO ACTION) plus the `document_versions.content_sha256` index, and dropping `document_versions.blob_path`, satisfies **AC-1**
2. DB backed `blob_store` plus `documents.py` call sites for upload, download, version content, edit, and restore, with dedup insert or reuse on PK conflict via savepoint retry (attempt insert, on integrity conflict roll back to the savepoint and re select the existing row; portable across SQLite and Postgres, no dialect upsert), satisfies **AC-2**, **AC-3**, **AC-4**, **AC-5**
3. Maintenance blob stage rewrite to zero reference row deletion with the existing min age setting, satisfies **AC-7**
4. `migrate-blobs --upload-dir PATH [--dry-run]` CLI command with verify before insert, per file commits, idempotency, file deletion after commit, missing file and mismatch reporting, and the `maintenance.blob_migrate` audit entry, satisfies **AC-6**, **AC-9**
5. Remove `UPLOAD_DIR` from settings, `.env.example`, `docker-compose.yml`, and delete the filesystem `blob_store` implementation; full suite green on SQLite, satisfies **AC-8**

## Consequences

**Positive**:

- One storage substrate: backups, replicas, and point in time recovery now cover document bytes with no separate volume to protect or forget.
- No orphaned files and no content addressed directory bookkeeping; dedup and retention become ordinary row operations.
- Upload atomicity improves: ciphertext inserts inside the business transaction, so a failed upload can no longer leave an orphaned blob file for maintenance to find later.

**Negative / tradeoffs**:

- Every document read now pulls ciphertext through Postgres instead of the filesystem; large files mean large row reads, mitigated by Postgres TOAST but still more database load per download than a file read.
- Database size grows by the full corpus ciphertext; backup windows and dump sizes increase accordingly.
- The migration has a real deploy window (see Migration plan) and deletes source files, so a copy taken before migration of `UPLOAD_DIR` is the rollback path.

**Neutral**:

- `content_sha256` keeps its name but gains a second job as the blob foreign key; `blob_path` disappears from the schema entirely.
- Tests must seed blob rows rather than files; conftest helpers change shape but not coverage.

## Migration plan

**Strategy**: big bang cutover inside one release, with a single pass verified data migration step between schema upgrade and traffic.

**Phases**:

1. Deploy code plus migration: `alembic upgrade head` creates `document_blobs` and drops `blob_path`. From this moment new writes go to the table; existing versions have no blob rows yet.
2. Run `python -m app migrate-blobs` against the still present `UPLOAD_DIR`: inserts verified rows, deletes files. Until it finishes, reads of existing documents fail the integrity check (accepted brief window, decided with the engineer).
3. Remove the upload volume and `UPLOAD_DIR` config in the same release.

**Rollback**: keep a copy of `UPLOAD_DIR` until the migration is verified in the target environment; reverting means restoring the files and the previous code. After files are deleted, rollback requires that copy.

**Risks**: a failed or partial `migrate-blobs` run leaves some documents unreadable until it is run again (the command is idempotent, so running it again resumes); a file whose hash does not verify is reported and left in place rather than silently dropped; very large corpora make a single run long, so the command commits per file rather than one giant transaction and interruption is safe because it is idempotent.

## Follow-up

- [ ] After the first production migration, confirm `pg_total_relation_size('document_blobs')` and backup duration stay acceptable; revisit object storage only if they do not (the deferred production hardening item already covers this).

## Rationale

Reasoning and options considered: see [rationale.md](rationale.md).
