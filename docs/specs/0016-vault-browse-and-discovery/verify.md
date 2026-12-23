# Verify: vault browse and discovery · spec 0016 · updated 2026-12-23
_Steps derived from spec 0016 acceptance criteria. `/check verify` runs these; `/test` locks the durable ones._

## UI / manual

- [x] Sign in as an enrolled `user` role account and call `GET /v1/vault` with no filters → every document the account may read appears (own, at or below clearance from any owner, actively shared), each row shows `owner_username`, `is_owner`, `access` (`own`/`shared`/`clearance`), and `folder_id` only on own rows → AC-1, AC-2, AC-3
- [x] Call `GET /v1/vault?classification=4&owner=<OWNER_NAME>` (owner in different case) → only matching rows; `owner=no_such_user` → empty `documents` with `total: 0`, not an error → AC-4
- [x] Call `GET /v1/vault?limit=2&offset=2` → second page ordered `updated_at` desc; `offset` past the end → empty array with real `total`; `limit=201` or `classification=9` → 422 → AC-4, AC-5
- [x] Revoke a share (or delete a document) and call `GET /v1/vault` again → the document is gone; a document above clearance with no share never appears under any filter → AC-6
- [x] Inspect the audit log after browse calls → exactly one `document.browse` allowed row per call with `details` `{"classification", "owner", "total"}`; admin/auditor get audited 403, unenrolled gets the MFA gate denial, anonymous gets 401 → AC-7
- [x] Call `GET /v1/documents/search?q=<term inside a shared above clearance doc>` → the doc is found; the same query against an unshared above clearance doc returns nothing; audit details stay `{"q", "total"}` → AC-8
- [x] Call `GET /v1/shares/mine` → still lists only actively shared documents → AC-9

## Commands

- [x] `uv run pytest tests/test_vault.py -x -q` → 6 passed → AC-1 through AC-9
- [x] `uv run pytest tests/test_shares.py -x -q` → all passed, including the updated search parity case → AC-8, AC-9
- [x] `uv run pytest -x -q` → full suite green → AC-1 through AC-9
- [x] `uv run ruff check . && uv run ruff format --check .` → clean → AC-1 through AC-9

## Acceptance-criteria coverage

- AC-1 covered by steps 1, 6 · AC-2 covered by step 1 · AC-3 covered by step 1 · AC-4 covered by steps 2, 3 · AC-5 covered by step 3 · AC-6 covered by steps 4, 6 · AC-7 covered by step 5 · AC-8 covered by step 6 · AC-9 covered by step 7
