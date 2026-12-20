# 0015 rationale: vault storage in database

The decision record for [index.md](index.md): context, options, and reasoning. `/develop` does not need this file.

## Context

Document bytes today live on the filesystem: `app/services/blob_store.py` encrypts each upload with AES-GCM and writes it content addressed under `UPLOAD_DIR` as `<sha256[:2]>/<sha256>.enc`, deduplicating by returning the existing path when the file is already there (refreshing its mtime as a retention signal). `document_versions.blob_path` stores the relative path, and `app/services/maintenance.py` runs an hourly orphan sweeper that scans the directory tree, checks references, and unlinks stale files.

Several forces shaped the decision. First, the vault pivot in the scope assumes documents live entirely in the database: filesystem storage splits the backup, replication, and recovery story in two, and every operator has to remember the volume exists. Second, the filesystem layout exists only to serve dedup and orphan collection, both of which become trivial row operations once bytes are rows. Third, the system is not yet in production: there is no live corpus to protect with a zero downtime migration, so a verified single pass move is acceptable where a strangler would be overkill for a larger system. Fourth, the strict rules already in force (AES-GCM at rest, integrity hash on every read, audit in the same transaction) must survive unchanged; only the substrate moves.

The cost of not deciding is that every later vault feature (browse, step up auth, retention policy) keeps building on a storage model the product direction has already abandoned.

## Options considered

### Option 1: Keep filesystem storage, harden it

Retain `blob_store` and `UPLOAD_DIR`, improve the sweeper and documentation, defer database storage to the production hardening slice.

**Pros**:
- Zero migration risk and zero new code
- Filesystem reads stay cheap for large blobs

**Cons**:
- Directly contradicts the vault pivot direction in the scope
- Backup, replication, and DR remain split across database and volume forever
- Orphan collection stays a filesystem scan with its mtime races

### Option 2: Per version ciphertext column, drop dedup

Add a `ciphertext` LargeBinary column directly on `document_versions` and store a copy per version; identical content stored twice.

**Pros**:
- Simplest possible schema, one table touched
- No shared row lifecycle to reason about

**Cons**:
- Loses dedup entirely: every version and every second upload of identical content stores a full ciphertext copy, inflating the database by the duplication factor
- Orphan collection still needs a reference count per row, same complexity as the blobs table without the dedup benefit
- Contradicts the scope's explicit ask to preserve dedup or drop it as a recorded decision; dropping it silently is worse

### Option 3: Database blob table with content hash dedup (chosen)

New `document_blobs` table keyed by plaintext SHA-256 holding ciphertext; `document_versions.content_sha256` becomes the foreign key; `blob_path` dropped; single pass verified migration command; filesystem path removed.

**Pros**:
- Preserves today's dedup exactly, now enforced by a primary key instead of filename convention and mtime tricks
- Orphan collection becomes a zero reference row delete, simpler and race free compared to directory scans
- Upload atomicity improves: ciphertext commits inside the business transaction, no orphaned files
- Single backup and recovery substrate for the whole vault

**Cons**:
- Every document read now streams ciphertext through Postgres rather than the filesystem
- The migration has a real (if brief and accepted) window where unmigrated documents are unreadable
- Deleting migrated source files makes the `UPLOAD_DIR` copy taken before migration the only rollback path

### Option 4: Object storage (S3 compatible)

Move blobs to object storage instead of Postgres, keeping dedup by key.

**Pros**:
- Cheapest per byte at scale, designed for large objects
- Keeps database rows small

**Cons**:
- Adds an external service, credentials, and a second failure domain for a system that explicitly deferred object storage to production hardening
- Operational reality: a managed object store is the right answer at real scale, but this deployment has no scale pressure and the scope already lists it as deferred; adopting it now is premature

## Rationale

Option 3 wins because it is the only option that satisfies the vault pivot (documents entirely in the database) while preserving the two properties the current design actually depends on: content dedup and verified migration. Option 2 is simpler but pays for it in duplicated ciphertext and still needs reference counting, so it is strictly worse on the axis that matters. Option 1 ignores the product direction. Option 4 solves a scale problem this system does not have and adds infrastructure the deferred production hardening item already reserves for later.

The migration approach (single pass verified command plus accepted brief window) is justified by the not yet in production state: there is no live traffic to protect with a strangler, the corpus is demo scale, and the command's verify then delete design means the worst case is a repeat run, not data loss. The `document_blobs` key choice (plaintext SHA-256 as primary key) is not incidental: `content_sha256` already holds exactly that value on every version, so the foreign key conversion requires no data rewrite and dedup falls out of the existing integrity hash for free.
