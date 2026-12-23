"""Content addressed encrypted blob storage in document_blobs (spec 0015)."""

import asyncio
import hashlib

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import DocumentBlob
from app.security import encryption


class BlobMissingError(Exception):
    """No document_blobs row exists for the requested content hash."""


def _digest(plaintext: bytes) -> str:
    return hashlib.sha256(plaintext).hexdigest()


async def seal(plaintext: bytes) -> tuple[str, bytes]:
    """Hash and encrypt plaintext off the event loop; returns (sha256, ciphertext)."""
    digest = await asyncio.to_thread(_digest, plaintext)
    ciphertext = await asyncio.to_thread(encryption.seal, plaintext)
    return digest, ciphertext


async def ensure(
    session: AsyncSession,
    digest: str,
    ciphertext: bytes,
    key_id: str | None,
    key_version: str | None,
) -> None:
    """Insert the blob row inside the caller's transaction, reusing on conflict.

    Identical plaintext maps to exactly one row (the PK enforces it). A
    concurrent insert of the same content surfaces as an IntegrityError at the
    savepoint; the savepoint rolls back and the committed row is kept. A Core
    insert is used so no pending ORM object survives the failed flush.
    """
    try:
        async with session.begin_nested():
            await session.execute(
                insert(DocumentBlob).values(
                    content_sha256=digest,
                    ciphertext=ciphertext,
                    key_id=key_id,
                    key_version=key_version,
                )
            )
    except IntegrityError:
        existing = await session.execute(
            select(DocumentBlob.content_sha256).where(DocumentBlob.content_sha256 == digest)
        )
        if existing.scalar_one_or_none() is None:
            raise


async def load(session: AsyncSession, digest: str) -> bytes:
    """Fetch ciphertext for digest and decrypt it off the event loop."""
    ciphertext = (
        await session.execute(
            select(DocumentBlob.ciphertext).where(DocumentBlob.content_sha256 == digest)
        )
    ).scalar_one_or_none()
    if ciphertext is None:
        raise BlobMissingError(digest)
    return await asyncio.to_thread(encryption.open_blob, ciphertext)
