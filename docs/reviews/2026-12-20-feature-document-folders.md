# Review, feature/document-folders, 2026-12-20

**Reviewed by**: review subagent (fresh eyes; author model unknown)
**Scope**: 17 files, branch vs origin/main (merge-base 5aabb34)
**Verdict**: Approve with nits

## Summary

Spec 0014 adds per-user classified folders: a `folders` table with `(owner_id, name_lower)` uniqueness, a nullable `documents.folder_id` with `ON DELETE RESTRICT`, six folder endpoints, `folder_id` on upload/PATCH/list, and a clearance-gated contents listing. The implementation is disciplined: denials are audited via `record_denial`, mutations plus audit appends run inside `audit.transact`, the non-empty delete guard counts documents across all classifications with the FK as backstop, and `name_lower` gives portable case-insensitive uniqueness. All 375 tests pass and ruff is clean. The findings below are narrow race windows, one contract ambiguity, and small info-leak/UX wrinkles; none block merge.

## Major

None.

## Minor

### 🟡 `folder_id` leaks on document responses for documents the caller does not own, `app/services/documents.py:106`

`to_meta` now always emits `folder_id`, and document read/search are deliberately clearance-scoped rather than owner-scoped (spec 0008 AC-2: "regardless of ownership"; spec 0009 shares). So any user cleared for a document can read another user's `folder_id` via `GET /v1/documents/{id}` or `/v1/documents/search`. Spec 0014 AC-9 only forbids folder identity in *share* responses and says clients resolve names via `GET /v1/folders` (which 404s for non-owners), so a bare uuid leaks little — but it does reveal that the document is filed and lets callers correlate folder ids across documents. If the intent is that folder identity is owner-private, scrub `folder_id` when `doc.owner_id != actor.id` in `read_meta`/search paths, or record in the spec that the uuid is intentionally visible.

### 🟡 Re-fetch inside the write transaction can return `None` and 500, `app/services/folders.py:166,206,264`

`get`, `update`, and `delete` pre-check ownership on `db`, then re-fetch inside `audit.transact` via `_owned_folder`. If the folder is deleted in the gap, `fresh` is `None`: `get` returns `None` into `_to_out` (AttributeError), `update`/`delete` dereference `fresh.name`/`fresh.classification`. Same shape in `documents.move` (`app/services/documents.py:316`): `fresh = await _fetch_document(...)` is dereferenced without a None check, and a folder deleted between `_writable_folder` and commit raises an uncaught `IntegrityError` (FK RESTRICT) that `transact` does not handle — only `AuditChainFork` is caught — producing a 500 instead of 404/409. The window is small and the pattern matches existing code (`edit` does the same), but a `None` guard mapping to 404/409 would be cheap.

### 🟡 FK-backstop delete race returns 409 without an audited denial, `app/services/folders.py:279-282`

AC-5 says a non-empty delete "is audited as denied," including the `ON DELETE RESTRICT` race path. The pre-transaction count check audits properly, but when a document is filed concurrently the `IntegrityError` branch raises 409 with no `folder.delete` denial row — the audit trail shows nothing for a denied delete. Same gap exists for duplicate-name 409s in `create`/`update` (`folders.py:101,234`), though the spec does not explicitly require auditing those.

### 🟡 `DocumentMoveRequest.folder_id` is required, so `PATCH /v1/documents/{id}` with `{}` is 422, `app/schemas/documents.py:51`

AC-8 describes `folder_id` as "optional" (uuid to file/move, explicit null to unfile). As written the field has no default, so an empty body is rejected rather than treated as a no-op. That is arguably fine — a move with no target is meaningless — but it is a contract ambiguity worth either a `= None` default or a line in the frontend docs stating the field is mandatory.

### 🟡 `name_lower` can exceed `String(200)` under Unicode expansion, `app/services/folders.py:83,211`

`name` is capped at 200 chars but `name.lower()` can expand characters (e.g. `İ` → `i̇`, two code points). A 200-char name of such characters produces a `name_lower` over 200 chars; on Postgres `VARCHAR(200)` raises a `DataError` (not `IntegrityError`), escaping the 409 handler and producing a 500. SQLite tests will never catch it. Either cap `name_lower` length in the schema or truncate/validate the lowered form.

## Nits

- ⚪ `app/services/folders.py:37` — `_deny` returns detail `"not found"` for any non-403 status, so the audited 409 non-empty delete responds with body `{"detail": "not found"}`. Status code is correct; the message is misleading.
- ⚪ `app/schemas/folders.py:27` / `app/api/folders.py` — `FolderOut.document_count` serializes as `null` on create/get/patch responses; the spec only defines it for the list endpoint. Harmless but slightly odd shape.
- ⚪ `app/services/folders.py:205-231` — a PATCH supplying unchanged values still appends a `folder.update` audit row with `details=None`. Spec asks for before/after of changed fields; an all-no-op PATCH arguably deserves a 422 or no audit row.
- ⚪ `app/api/folders.py:15` — `OFFICER = UserRole.USER` naming is confusing (pre-existing pattern in `documents.py`, consistent at least).

## Strengths

- Audit discipline is exemplary: every mutation and denial runs inside `audit.transact`/`record_denial`, denials carry structured `reason`/`details`, and the folder-clearance denial uses the spec-mandated `folder.access` action while allowed listings use `folder.documents`.
- The delete guard is correctly layered: count across *all* classifications before the transaction, `ON DELETE RESTRICT` as the authoritative race backstop, and the losing side of a rename race resolves as 409 via the unique constraint.
- Test suite is genuinely strong: 29 tests cover every AC including the subtle ones — unreadable-document delete guard, `document_count` excluding docs above current clearance, folder level never gating direct document access, `folder_id` surviving edit/restore, and share responses carrying no folder identity.
- Migration is portable (batch alter for the SQLite FK, `sa.Uuid`, matching constraint/index names between model and migration) and the chain stays linear off `d4e5f6a7b8c9`.

## Test coverage

Well covered. `tests/test_folders.py` exercises all twelve ACs end to end through the real ASGI app with real sessions, MFA, and the audit chain. Untested edges (all minor): the concurrent-delete/folder-gone-during-transaction races above, `PATCH /v1/documents/{id}` with an empty body, the `name_lower` Unicode expansion case, and duplicate-name 409 audit behavior. No meaningful gaps for merge.
