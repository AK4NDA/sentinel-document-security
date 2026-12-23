# Review, vault browse and discovery (uncommitted on main), 2026-12-23

**Reviewed by**: SWE-2 Flash (author on SWE-2 Flash; same-model review, cross-model guarantee unavailable in this environment)
**Scope**: 6 source files + 2 test files, uncommitted working tree on `main`
**Verdict**: Approve with nits

## Summary

Adds `GET /v1/vault` returning the caller's full readable set (own, cleared, shared) with per-row access basis, filters, and SQL pagination, plus an `OR EXISTS` share arm in search candidates so both discovery surfaces cover the same set. The implementation closely mirrors `_readable_document` and the established audit transact pattern; tests trace every acceptance criterion including edge cases. One real but narrow crash path exists in owner filter resolution, plus minor polish items.

## Minor

### 🟡 Owner filter can 500 on case-variant usernames, `app/services/vault.py:50`

**Problem**: `_resolve_owner` runs `select(User.id).where(func.lower(User.username) == owner.lower())).scalar_one_or_none()`. `users.username` uniqueness is case-sensitive (plain `unique=True`, and `create_user` stores the payload verbatim), so `Alice` and `alice` can coexist. If they do, the lowercased match returns two rows and `scalar_one_or_none()` raises `MultipleResultsFound`, surfacing as an unaudited 500 on `GET /v1/vault?owner=alice`.

**Why it matters**: a user-supplied query param can crash the endpoint. Reachability requires an admin to have created case-variant usernames, which is unusual but permitted today.

**Suggested fix**: make the resolution total, e.g. order and `limit(1)`, or return the first match deterministically; alternatively treat multiple case-fold matches as "pick the exact-case match first, else first by id". A case-insensitive unique constraint on `users.username` would fix the root cause but is a bigger change worth its own spec note.

## Nits

- ⚪ `app/services/vault.py:92`, the `browse` docstring says "unfiltered total" but `total` is filtered by `classification`/`owner` (only pagination is excluded); reword to "pre-pagination total".
- ⚪ `app/services/vault.py:50`, `func.lower(User.username)` cannot use the username index; harmless at user-table scale and consistent with the spec's lookup intent, noted only because the spec called it an "indexed lookup".
- ⚪ `tests/test_shares.py:380`, `test_shared_doc_stays_out_of_search_and_own_list` now asserts the shared doc IS found by search; the name still says "stays out of search". Rename to reflect the spec 0016 behavior.
- ⚪ `app/api/vault.py:24`, `owner` has no `max_length`; an oversized value just misses and returns an empty page, so this is cosmetic.

## Strengths

- The readable-set predicate is a faithful SQL mirror of `_readable_document` (clearance arm OR active share arm, inner join on `current_version_id` excluding versionless docs), and the module docstring explicitly warns future editors to keep the two aligned.
- Response objects are built before `audit.transact`, matching the fork-safe pattern used by `search` and `list_mine`; the audit details shape is exactly the specced `{"classification", "owner", "total"}`.
- `access` derivation correctly distinguishes `shared` (share is what admits the read) from `clearance`, including the both-apply case, and `folder_id` scrubbing for non-owners matches `to_meta`.
- Tests are unusually thorough for the surface: union semantics, all three access values, folder scrub, lowered-clearance hiding, versionless exclusion, filter validation, pagination edge (offset past end), live revocation, audit row shape, role/gate/anon denials, and search parity in both directions.

## Test coverage

`TESTS = configured` (pytest). All new logic is covered: `tests/test_vault.py` (9 tests) maps to AC-1 through AC-9 including the lowered-clearance, shared-but-cleared, and versionless edges; `tests/test_search.py` and the updated `tests/test_shares.py` case cover the widened candidate predicate and its audit shape. The only uncovered path is the case-variant username 500 above, which no test exercises because it needs duplicate-case users.
