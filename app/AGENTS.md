# app/

The whole backend lives here: one FastAPI app (`main.py`), a management CLI (`cli.py` / `__main__.py`, `python -m app create-admin` is the only way to create admin accounts), and six packages.

## Overview

Layered monolith. Routers in `api/` are thin: they parse requests, call one service function, and map results to responses. All policy, crypto, audit, and session logic lives in `services/`. `models/` holds SQLAlchemy declarative tables plus shared column helpers in `common.py` and enums in `enums.py`. `schemas/` holds Pydantic request/response shapes. `security/` holds crypto primitives (passwords, TOTP, blob encryption). `core/` holds settings, the async engine/session factory, and logging.

## Key files

| File | Owns |
|---|---|
| `main.py` | App factory, middleware, router registration, lifespan |
| `api/deps.py` | Session auth dependencies: cookie and Bearer, per request user re-read, MFA enrollment gate |
| `services/policy.py` | Deny by default access checks (clearance, role) |
| `services/audit.py` | Hash chained audit append, canonical hashing, `verify_chain`, `verify_summary`, `list_entries` |
| `services/alerts.py` | Alert classifier hooked inside `audit.append`, hourly cap, alert feed list and acknowledge |
| `api/alerts.py` | `GET /v1/alerts` and `POST /v1/alerts/{id}/acknowledge` for admin and auditor |
| `services/documents.py` | Document loop: upload, read, version, delete, folder filing with policy + audit |
| `services/folders.py` | Personal classified folders: CRUD, clearance gated contents, audited (spec 0014) |
| `services/mfa.py` | TOTP enrollment, pending challenge tokens, verify exchange |
| `services/step_up.py` | Step up grants for sensitive downloads: challenge issue/confirm, `X-Step-Up-Grant` validation, revocation (spec 0017) |
| `services/sessions.py` | Opaque token issue, SHA-256 storage, sliding expiry, revocation |
| `services/search.py` | Full text search over sealed `search_text` extracts |
| `services/text_extract.py` | Plaintext extraction for search indexing (pypdf, python-docx, openpyxl, python-pptx) |
| `security/encryption.py` | AES-GCM master key blob encryption |
| `models/audit_log.py` | Append only audit table; `prev_hash` unique prevents chain forks |
| `cli.py` | `create-admin` bootstrap command |

## Conventions

- Async everywhere: services take `AsyncSession`, endpoints use `Depends`; blocking crypto goes through `anyio.to_thread`.
- One audited behavior per route: success, denial, and enrollment gate share one action name; allow and deny commit in the same transaction as the mutation.
- Audit actor is stored as a snapshot (id, username, role), never a live FK, so records survive deletes.
- The alert classifier runs inside `audit.append` on every append path; `alert.*` actions never raise alerts, and `ALERT_HOURLY_CAP` (default 20) caps alerts per actor per type per rolling hour as a best effort bound.
- Classification is an `IntEnum` rank 1 to 5 (`UNCLASSIFIED` to `TOP_SECRET`); read allowed when `user.clearance >= classification`, writes pinned to the writer's clearance (strict no write down).
- Folders are owner private compartments: `folder.classification` gates only `GET /v1/folders/{id}/documents`, document access rules are unchanged, and `to_meta` scrubs `folder_id` for non owners.
- `mfa_challenges` and sessions store only SHA-256 token hashes; TOTP secrets are AES-GCM sealed on the user row.
- Account lockout (5 failures, 15 minutes) is shared across login, MFA verify, enroll confirm, and step up confirm via `services/lockout.py`.
- `mfa_challenges.purpose` scopes challenges to `login` or `step_up`; challenge cleanup and verify select only same purpose rows, and `step_up_grants` stores only SHA-256 grant hashes presented as the `X-Step-Up-Grant` header (spec 0017).
- SECRET and TOP_SECRET content downloads require step up after readability checks and before blob load; the denial mints a challenge and audits `auth.step_up` plus the download denial in one transaction. User disable, password reset, and MFA reset delete the target's grants and pending step up challenges inside their audit transaction.
- `document_versions.search_text` is an AES-GCM sealed plaintext extract capped at 2 MB, written on upload/edit/restore; `services/search.py` filters candidates by clearance in SQL, then decrypts and token matches in memory. Extraction is CPU bound and runs via `asyncio.to_thread`.
- Step up confirm shares `users.totp_last_counter` with login verify, so a TOTP code cannot be reused across purposes inside its validity window; tests mint next step codes to stay fresh.

## Gotchas

- The audit chain genesis `prev_hash` is 64 zero characters, not NULL; `prev_hash` has a unique constraint, so concurrent appends retry on `AuditChainFork`.
- Enabling a disabled account revives its unexpired sessions; revoke sessions before re-enabling if the disable was for compromise.
- Tests override `get_db` with an in memory SQLite factory from `tests/conftest.py`; set env vars before importing `app` modules.
- `MASTER_KEY` must be base64 of exactly 32 bytes or settings validation fails at startup.

## Related specs

- [0001 stack and architecture](../docs/specs/0001-stack-architecture/index.md)
- [0002 data model](../docs/specs/0002-data-model/index.md)
- [0003 core classified document loop](../docs/specs/0003-core-classified-document-loop/index.md)
- [0004 MFA and login protection](../docs/specs/0004-mfa-login-protection/index.md)
- [0005 administration and account lifecycle](../docs/specs/0005-administration-account-lifecycle/index.md)
- [0006 auditor access and log verification](../docs/specs/0006-auditor-access-log-verification.md)
- [0007 document version history](../docs/specs/0007-document-version-history/index.md)
- [0008 full text search](../docs/specs/0008-full-text-search/index.md)
- [0009 per user document sharing](../docs/specs/0009-per-user-document-sharing/index.md)
- [0010 access alerts](../docs/specs/0010-access-alerts/index.md)
- [0011 runnable demo packaging](../docs/specs/0011-runnable-demo-packaging/index.md)
- [0012 maintenance and retention](../docs/specs/0012-maintenance-retention.md)
- [0013 audit log export](../docs/specs/0013-audit-log-export.md)
- [0014 document folders](../docs/specs/0014-document-folders.md)
- [0015 vault storage in database](../docs/specs/0015-vault-storage-in-database/index.md)
- [0016 vault browse and discovery](../docs/specs/0016-vault-browse-and-discovery/index.md)
- [0017 step up auth for sensitive reads](../docs/specs/0017-step-up-auth-sensitive-reads/index.md)

_Drafted by /audit from the repo, worth a quick human pass. Edit freely: once a line stops matching this draft, later runs treat it as curated and will flag rather than overwrite it._
