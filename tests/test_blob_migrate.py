"""migrate-blobs service tests (spec 0015 AC-6, AC-9)."""

import hashlib
import uuid
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

import app.cli as cli
from app.models import (
    AuditLog,
    Base,
    ClassificationLevel,
    Document,
    DocumentBlob,
    DocumentVersion,
    User,
)
from app.security import encryption
from app.services import blob_store
from app.services.blob_migrate import MIGRATE_ACTION, migrate_blobs


@pytest.fixture
async def legacy_factory(tmp_path):
    """In memory DB without FK enforcement so legacy versions can lack blobs."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    yield maker, tmp_path
    await engine.dispose()


async def _legacy_version(session_factory, content: bytes) -> str:
    """Insert a document version whose blob row does not exist yet."""
    digest = hashlib.sha256(content).hexdigest()
    suffix = uuid.uuid4().hex[:8]
    async with session_factory() as session:
        user = User(
            username=f"u{suffix}",
            email=f"u{suffix}@example.com",
            password_hash="x",
        )
        session.add(user)
        await session.flush()
        doc = Document(title="legacy", owner_id=user.id)
        session.add(doc)
        await session.flush()
        session.add(
            DocumentVersion(
                document_id=doc.id,
                version_number=1,
                classification=ClassificationLevel.UNCLASSIFIED,
                content_sha256=digest,
                size_bytes=len(content),
                mime_type="text/plain",
                key_id="master",
                key_version="1",
                created_by=user.id,
            )
        )
        await session.commit()
    return digest


def _legacy_file(upload_dir: Path, digest: str, raw: bytes) -> Path:
    path = upload_dir / digest[:2] / f"{digest}.enc"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


async def _blob_count(session_factory) -> int:
    async with session_factory() as session:
        return (await session.execute(select(func.count()).select_from(DocumentBlob))).scalar_one()


async def _migrate_entries(session_factory) -> list[AuditLog]:
    async with session_factory() as session:
        result = await session.execute(select(AuditLog).where(AuditLog.action == MIGRATE_ACTION))
        return list(result.scalars().all())


# AC-6: files are verified then moved into document_blobs, idempotent rerun
async def test_migrate_blobs_moves_verified_files(legacy_factory):
    factory, upload_dir = legacy_factory
    content_a = b"first document bytes"
    content_b = b"second document bytes"
    digest_a = await _legacy_version(factory, content_a)
    digest_b = await _legacy_version(factory, content_b)
    # two versions sharing identical content dedup to one hash and one file
    await _legacy_version(factory, content_a)
    raw_a = encryption.seal(content_a)
    raw_b = encryption.seal(content_b)
    file_a = _legacy_file(upload_dir, digest_a, raw_a)
    file_b = _legacy_file(upload_dir, digest_b, raw_b)

    report = await migrate_blobs(factory, upload_dir)

    assert report.files_seen == 2
    assert report.verified == 2
    assert report.rows_inserted == 2
    assert report.failed == 0
    assert report.files_deleted == 2
    assert not file_a.exists() and not file_b.exists()
    assert await _blob_count(factory) == 2

    async with factory() as session:
        blob = (
            await session.execute(
                select(DocumentBlob).where(DocumentBlob.content_sha256 == digest_a)
            )
        ).scalar_one()
        assert blob.key_id == "master" and blob.key_version == "1"
        assert await blob_store.load(session, digest_a) == content_a
        assert await blob_store.load(session, digest_b) == content_b

    entries = await _migrate_entries(factory)
    assert len(entries) == 1
    assert entries[0].actor_username == "system"
    assert entries[0].details["files_seen"] == 2
    assert entries[0].details["rows_inserted"] == 2
    assert entries[0].details["verified"] == 2
    assert entries[0].details["failed"] == 0
    assert entries[0].details["files_deleted"] == 2

    second = await migrate_blobs(factory, upload_dir)
    assert second.files_seen == 0
    assert second.rows_inserted == 0
    assert len(await _migrate_entries(factory)) == 2


# AC-9: dry run verifies everything but writes no rows, deletes nothing, no audit
async def test_migrate_blobs_dry_run_writes_nothing(legacy_factory):
    factory, upload_dir = legacy_factory
    content = b"dry run bytes"
    digest = await _legacy_version(factory, content)
    path = _legacy_file(upload_dir, digest, encryption.seal(content))

    report = await migrate_blobs(factory, upload_dir, dry_run=True)

    assert report.files_seen == 1
    assert report.verified == 1
    assert report.rows_inserted == 0
    assert report.files_deleted == 0
    assert report.failed == 0
    assert path.exists()
    assert await _blob_count(factory) == 0
    assert await _migrate_entries(factory) == []


# AC-6, AC-9: missing files and verification failures are reported, left alone
async def test_migrate_blobs_reports_failures_and_keeps_files(legacy_factory):
    factory, upload_dir = legacy_factory

    missing_digest = await _legacy_version(factory, b"no file on disk")

    mismatch_content = b"expected bytes"
    mismatch_digest = await _legacy_version(factory, mismatch_content)
    mismatch_path = _legacy_file(upload_dir, mismatch_digest, encryption.seal(b"different bytes"))

    garbage_digest = await _legacy_version(factory, b"garbage blob")
    garbage_path = _legacy_file(upload_dir, garbage_digest, b"not-a-sealed-blob")

    report = await migrate_blobs(factory, upload_dir)

    assert report.files_seen == 3
    assert report.verified == 0
    assert report.rows_inserted == 0
    assert report.files_deleted == 0
    assert report.failed == 3
    assert report.errors[missing_digest] == "missing_file"
    assert report.errors[mismatch_digest] == "hash_mismatch"
    assert report.errors[garbage_digest] == "decrypt_failed"
    assert mismatch_path.exists() and garbage_path.exists()
    assert await _blob_count(factory) == 0

    entries = await _migrate_entries(factory)
    assert len(entries) == 1
    assert entries[0].details["failed"] == 3
    assert entries[0].details["errors"][missing_digest] == "missing_file"


# cli wiring: the subcommand parses and runs through SessionLocal
def test_cli_migrate_blobs_dry_run(tmp_path, monkeypatch, capsys):
    import asyncio

    engine = create_async_engine("sqlite+aiosqlite:///:memory:", poolclass=StaticPool)

    async def seed():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
        content = b"cli dry run"
        digest = await _legacy_version(maker, content)
        _legacy_file(tmp_path, digest, encryption.seal(content))
        return maker

    factory = asyncio.run(seed())
    monkeypatch.setattr(cli, "SessionLocal", factory)

    assert cli.main(["migrate-blobs", "--upload-dir", str(tmp_path), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "dry run complete" in out
    assert "files seen: 1" in out
