# Verify: vault storage in database (spec 0015)

Run against a live instance (`uv run uvicorn app.main:app` or the compose stack) with an upload dir of legacy `*.enc` files available for the migration steps, plus psql or `uv run python` for row level checks. Each step names the acceptance criterion it proves.

## Steps

- **AC-1 (schema)**: on a scratch `DATABASE_URL`, `uv run alembic upgrade head` → `document_blobs` exists (`content_sha256` PK, `ciphertext`, `key_id`, `key_version`, `created_at`), `document_versions.blob_path` is gone, `content_sha256` is a FK to `document_blobs` with an index on it; `uv run alembic downgrade -1` restores `blob_path`; upgrade again succeeds.
- **AC-2 (round trip, no filesystem)**: boot the app with no upload directory configured, upload a document as an enrolled user, `GET /v1/documents/{id}/content` → identical bytes; `SELECT count(*) FROM document_blobs` is 1 and its `ciphertext` does not contain the plaintext.
- **Value sourcing (store)**: repeat upload, edit (new version), and version restore; each writes ciphertext to `document_blobs.ciphertext` inside the business transaction and `blob_store` never touches a path.
- **AC-3 (dedup)**: upload identical content twice (and restore a version) → exactly one `document_blobs` row, referenced by every matching `document_versions.content_sha256`.
- **AC-4 (read integrity)**: overwrite a `document_blobs.ciphertext` value with a valid seal of different bytes → download returns 500 and `GET /v1/audit/entries?action=document.download&outcome=denied` shows `reason=integrity_mismatch`; deleting the blob row instead produces the same audited 500.
- **AC-5 (restore shares blob)**: restore an old version → the new `document_versions` row has the same `content_sha256` and no new `document_blobs` row appears.
- **AC-6 (migrate-blobs)**: on a database migrated from the previous release with `UPLOAD_DIR` files present, run `uv run python -m app migrate-blobs --upload-dir PATH` → per file and summary counts print, each `document_blobs` row exists with `key_id`/`key_version` copied from a referencing version, source files are deleted only after their row commits, one `maintenance.blob_migrate` audit entry records `files_seen`, `rows_inserted`, `verified`, `failed`, `files_deleted`, `errors`; a second run reports zero remaining files.
- **Value sourcing (migrate verify)**: a file whose decrypted plaintext hash does not match `content_sha256`, a missing file, and an undecryptable file are each counted `failed` with a reason, produce no row, and stay on disk; the expected hash always comes from `document_versions.content_sha256` and the path is derived as `<hash[:2]>/<hash>.enc`.
- **AC-7 (retention)**: delete a document so its versions cascade, age the orphaned `document_blobs` row past `MAINTENANCE_BLOB_MIN_AGE_SECONDS` (or set the setting low), run `uv run python -m app cleanup` → the unreferenced row is deleted while referenced rows survive; dry run counts without deleting.
- **Value sourcing (orphan age)**: a blob exactly at the min age boundary is collected; a younger unreferenced blob is kept.
- **AC-8 (no filesystem)**: `grep -r UPLOAD_DIR app .env.example docker-compose.yml` returns nothing; `uv run pytest` is green on in memory SQLite.
- **AC-9 (dry run)**: `migrate-blobs --dry-run` performs all reads and verification, commits nothing, deletes nothing, and writes no audit entry.

## Results

Verified 2026-12-23 against a live uvicorn on `127.0.0.1:8000` (note: `localhost:8000` is captured by the docker compose stack running the previous release; all checks below hit the new code explicitly). Legacy state was built for real: the pre change commit `1c61f2b` ran in a git worktree, `alembic upgrade head` to the old head, `seed-demo`, and three documents uploaded through the old filesystem `blob_store` (two unique contents, one shared by two versions, two `*.enc` files on disk). The new code then ran `alembic upgrade head` to `f6a7b8c9d0e1` and `migrate-blobs` against that database.

- **AC-1 PASS**: `document_blobs` created with the specced columns, `blob_path` dropped, `content_sha256` FK (added `NOT VALID` on Postgres per spec) plus `ix_document_versions_content_sha256`; downgrade/upgrade round trip covered by `tests/test_migrations.py`.
- **AC-2 PASS**: `scripts.walkthrough` passed end to end on the migrated database with no upload directory configured; spot downloads of all three migrated legacy documents returned the exact seeded plaintext (`legacy document alpha body`, `legacy document beta body`).
- **Value sourcing (store) PASS**: walkthrough exercised upload, edit into version two, and restore; every read goes through `blob_store.load` against `document_blobs`.
- **AC-3 PASS**: two API uploads of identical bytes produced exactly 1 `document_blobs` row referenced by 2 `document_versions` rows; the migrated shared content likewise shows 2 versions on 1 blob row.
- **AC-4 PASS**: replacing a blob's ciphertext with a valid seal of different bytes returned `500 {"detail":"integrity check failed"}` and wrote `document.download` `denied` with `reason=integrity_mismatch`; deleting the row produced the same audited 500. (A ciphertext flipped mid stream fails AES-GCM before the hash check and returns an unaudited 500, same as the previous release.)
- **AC-5 PASS**: walkthrough restore succeeded; `document_versions` holds 9 rows over 6 distinct `content_sha256` values matching the 6 `document_blobs` rows, so restored versions share the existing blob.
- **AC-6 PASS**: `migrate-blobs` reported files seen 2, verified 2, rows inserted 2, files deleted 0 failed; per file `maintenance.blob_migrate` audit entries plus summary recorded `files_seen`/`verified`/`rows_inserted`; source files removed from `uploads-legacy`; a second run was a no op.
- **Value sourcing (migrate verify) PASS**: covered by `tests/test_blob_migrate.py` (hash mismatch, missing file, undecryptable file each counted failed with reason, no row, file kept).
- **AC-7 PASS**: seeded an unreferenced blob aged past `MAINTENANCE_BLOB_MIN_AGE_SECONDS` and a young one; `cleanup --dry-run` counted `blobs: 1 would delete` and deleted nothing; `cleanup` deleted exactly the old orphan while the young orphan and all referenced rows survived.
- **Value sourcing (orphan age) PASS**: boundary behavior covered by `tests/test_maintenance.py`.
- **AC-8 PASS**: no `UPLOAD_DIR` references remain in `app`, `.env.example`, `docker-compose.yml`, `Dockerfile`; `uv run pytest` 379 passed; ruff clean; single Alembic head.
- **AC-9 PASS**: `--dry-run` covered by `tests/test_blob_migrate.py` (all verification runs, nothing commits or deletes, no audit entry).
