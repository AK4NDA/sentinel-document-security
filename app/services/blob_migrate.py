"""One pass migration of legacy filesystem blobs into document_blobs (spec 0015)."""

import asyncio
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

import structlog
from sqlalchemy import exists, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import DocumentBlob, DocumentVersion
from app.security import encryption
from app.services import audit

logger = structlog.get_logger(__name__)

MIGRATE_ACTION = "maintenance.blob_migrate"
FK_CONSTRAINT = "fk_document_versions_content_sha256"


@dataclass
class BlobMigrateReport:
    dry_run: bool = False
    files_seen: int = 0
    rows_inserted: int = 0
    verified: int = 0
    failed: int = 0
    files_deleted: int = 0
    fk_validated: bool = False
    errors: dict[str, str] = field(default_factory=dict)

    def audit_details(self) -> dict:
        return {
            "files_seen": self.files_seen,
            "rows_inserted": self.rows_inserted,
            "verified": self.verified,
            "failed": self.failed,
            "files_deleted": self.files_deleted,
            "errors": self.errors,
        }


async def _pending_hashes(
    session: AsyncSession,
) -> list[str]:
    """Distinct content hashes referenced by versions with no blob row."""
    has_blob = exists().where(DocumentBlob.content_sha256 == DocumentVersion.content_sha256)
    stmt = select(DocumentVersion.content_sha256).where(~has_blob).distinct()
    return list((await session.execute(stmt)).scalars().all())


async def _key_metadata(session: AsyncSession, digest: str) -> tuple[str | None, str | None]:
    row = (
        await session.execute(
            select(DocumentVersion.key_id, DocumentVersion.key_version)
            .where(DocumentVersion.content_sha256 == digest)
            .limit(1)
        )
    ).one()
    return row.key_id, row.key_version


async def _insert_blob(
    session_factory: async_sessionmaker[AsyncSession],
    digest: str,
    ciphertext: bytes,
    key_id: str | None,
    key_version: str | None,
) -> bool:
    """Insert the blob row in its own committed transaction. Idempotent."""
    async with session_factory() as session:
        existing = await session.execute(
            select(DocumentBlob.content_sha256).where(DocumentBlob.content_sha256 == digest)
        )
        if existing.scalar_one_or_none() is not None:
            return False
        session.add(
            DocumentBlob(
                content_sha256=digest,
                ciphertext=ciphertext,
                key_id=key_id,
                key_version=key_version,
            )
        )
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()
            return False
        return True


async def _validate_fk(session_factory: async_sessionmaker[AsyncSession]) -> bool:
    """Validate the deferred FK on Postgres; a no-op elsewhere."""
    engine = session_factory.kw["bind"]
    if engine.sync_engine.dialect.name != "postgresql":
        return False
    async with session_factory() as session:
        await session.execute(
            text(f"ALTER TABLE document_versions VALIDATE CONSTRAINT {FK_CONSTRAINT}")
        )
        await session.commit()
    return True


async def migrate_blobs(
    session_factory: async_sessionmaker[AsyncSession],
    upload_dir: Path,
    *,
    dry_run: bool = False,
) -> BlobMigrateReport:
    """Move legacy *.enc files into document_blobs, verifying each by decrypt
    and rehash before its row commits; the file is deleted only afterwards."""
    report = BlobMigrateReport(dry_run=dry_run)
    async with session_factory() as session:
        hashes = await _pending_hashes(session)

    for digest in hashes:
        report.files_seen += 1
        path = upload_dir / digest[:2] / f"{digest}.enc"
        try:
            raw = await asyncio.to_thread(path.read_bytes)
        except OSError:
            report.failed += 1
            report.errors[digest] = "missing_file"
            continue
        try:
            plaintext = await asyncio.to_thread(encryption.open_blob, raw)
        except Exception:
            report.failed += 1
            report.errors[digest] = "decrypt_failed"
            continue
        if hashlib.sha256(plaintext).hexdigest() != digest:
            report.failed += 1
            report.errors[digest] = "hash_mismatch"
            continue
        report.verified += 1
        if dry_run:
            continue
        async with session_factory() as session:
            key_id, key_version = await _key_metadata(session, digest)
        inserted = await _insert_blob(session_factory, digest, raw, key_id, key_version)
        if inserted:
            report.rows_inserted += 1
        try:
            await asyncio.to_thread(path.unlink)
        except FileNotFoundError:
            report.files_deleted += 1
        except OSError as exc:
            logger.warning("blob migrate unlink failed", path=str(path), error=str(exc))
        else:
            report.files_deleted += 1

    if not dry_run:
        await audit.append_with_retry(
            session_factory,
            action=MIGRATE_ACTION,
            outcome="allowed",
            actor_username="system",
            target_type="maintenance",
            details=report.audit_details(),
        )
        if report.failed == 0:
            try:
                report.fk_validated = await _validate_fk(session_factory)
            except Exception as exc:
                logger.warning("blob FK validation failed", error=str(exc))
    return report
