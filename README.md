# Classified Document Access Control

Backend for a classified document access control system. It enforces **Bell–LaPadula** rules (no read up, no write down) combined with **role based access control**, **deny by default** semantics, **AES-GCM encrypted file storage**, and a **hash chained audit log** that records every allowed and denied attempt.

It is a backend-only API — there is no frontend yet.

## Features

- **Authentication & sessions** — password + mandatory TOTP MFA enrollment, opaque session tokens stored as SHA-256 hashes, sliding expiry, revocation, and account lockout.
- **Roles** — `admin` (user management), `user` (the only role that touches documents), `auditor` (read-only access to the audit log and chain verification).
- **Documents** — upload, versioning, history, restore, encrypted at rest, content-addressed storage, 25 MB cap, MIME allowlist, full-text search over extracted PDF/DOCX/XLSX/PPTX/text content (stored only as ciphertext).
- **Sharing** — owners can grant read access to specific users regardless of their clearance.
- **Audit** — append-only, hash-chained `audit_log`; `POST /v1/audit/verify` recomputes the full chain.
- **Maintenance** — scheduled cleanup of dead sessions, MFA challenges, revoked shares, and orphaned blobs.

## Tech stack

- Python 3.12, async end to end
- FastAPI + Pydantic v2 (REST under `/v1`)
- SQLAlchemy 2.x async + Alembic
- PostgreSQL 16 (compose) / SQLite via aiosqlite (dev & tests)
- `uv` for package management (committed `uv.lock`)

## Prerequisites

- [uv](https://docs.astral.sh/uv/) installed
- Docker + Docker Compose (only for the full-stack Postgres setup)

## Quick start (local dev, SQLite)

```bash
git clone https://github.com/AK4NDA/sentinel-document-security.git
cd project-beta

# Generate a MASTER_KEY (base64-encoded 32 bytes)
python -c "import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"

# Create your .env and paste the key into MASTER_KEY
cp .env.example .env

# Install dependencies
uv sync

# Run migrations
uv run alembic upgrade head

# Bootstrap the first admin (only way to create admins)
uv run python -m app create-admin --username admin --email admin@example.com

# Start the dev server
uv run uvicorn app.main:app --reload
```

The API is then at `http://localhost:8000`, with interactive docs at `/docs`.

## Full stack with Postgres (Docker Compose)

```bash
cp .env.example .env   # set MASTER_KEY as above
docker compose up --build
```

This builds the API image and starts PostgreSQL 16; the app runs migrations on startup. The API is exposed on port `8000` (override with `API_PORT`).

## Tests, lint, format

```bash
uv run pytest          # in-memory SQLite, rate limits off
uv run ruff check .
uv run ruff format .
```

Optional git hooks (ruff check + format): `uv run pre-commit install`

## Useful commands

```bash
# Run a one-off admin CLI command
uv run python -m app create-admin --username ... --email ...

# Walkthrough script
uv run python -m app.scripts.walkthrough
```

## Configuration

All settings are environment variables (see `.env.example`):

- `MASTER_KEY` — required; base64-encoded 32-byte AES key for encrypting document blobs, TOTP secrets, and tokens. Never commit it.
- `DATABASE_URL` — defaults to local SQLite (`sqlite+aiosqlite:///./data/dev.db`); compose sets the Postgres URL.
- `RATE_LIMIT_*` — per-endpoint rate limits; set `RATE_LIMIT_ENABLED=false` to disable.
- `SESSION_TTL_SECONDS`, `CORS_ORIGINS`, `LOG_LEVEL`, etc.

## Layout

```
app/
  api/          thin FastAPI routers
  services/     business logic (policy, audit, documents, sessions, ...)
  repositories/ queries
  schemas/      Pydantic request/response models
  models/       SQLAlchemy models
  security/     crypto primitives (AES-GCM, Argon2, TOTP)
  core/         config, logging, dependencies
alembic/        migrations
tests/          pytest suite
docs/           specs and scope
```

See `AGENTS.md` for architecture rules and conventions.
