"""Personal document folders behind the BLP policy (spec 0014)."""

import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Document, DocumentVersion, Folder, User
from app.schemas.documents import DocumentMeta
from app.services import audit
from app.services.documents import to_meta

MAX_NAME_LENGTH = 200


async def _deny(
    db: AsyncSession,
    action: str,
    actor: User,
    reason: str,
    folder_id: uuid.UUID | None = None,
    status_code: int = status.HTTP_403_FORBIDDEN,
    details: dict | None = None,
    message: str | None = None,
) -> None:
    await audit.record_denial(
        db,
        action=action,
        actor=actor,
        reason=reason,
        target_type="folder" if folder_id else None,
        target_id=str(folder_id) if folder_id else None,
        details=details,
    )
    detail = message or ("forbidden" if status_code == 403 else "not found")
    raise HTTPException(status_code, detail)


def _clean_name(name: str) -> str:
    cleaned = name.strip()
    if not cleaned:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "name must not be blank")
    if len(cleaned.lower()) > MAX_NAME_LENGTH:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "name too long")
    return cleaned


async def _owned_folder(
    session: AsyncSession, folder_id: uuid.UUID, owner_id: uuid.UUID
) -> Folder | None:
    result = await session.execute(
        select(Folder).where(Folder.id == folder_id, Folder.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def _fetch_owned(db: AsyncSession, actor: User, folder_id: uuid.UUID, action: str) -> Folder:
    folder = await _owned_folder(db, folder_id, actor.id)
    if folder is None:
        await _deny(
            db, action, actor, "not_owner_or_missing", status_code=status.HTTP_404_NOT_FOUND
        )
    return folder


async def create(db: AsyncSession, actor: User, *, name: str, classification: int) -> Folder:
    name = _clean_name(name)
    if classification > actor.clearance:
        await _deny(
            db,
            "folder.create",
            actor,
            "clearance",
            details={"name": name, "classification": classification},
        )
    snapshot = audit.actor_kwargs(actor)
    owner_id = actor.id

    async def attempt(session: AsyncSession) -> Folder:
        folder = Folder(
            owner_id=owner_id,
            name=name,
            name_lower=name.lower(),
            classification=classification,
        )
        session.add(folder)
        await session.flush()
        await audit.append(
            session,
            action="folder.create",
            outcome="allowed",
            target_type="folder",
            target_id=str(folder.id),
            details={"name": name, "classification": classification},
            **snapshot,
        )
        return folder

    try:
        return await audit.transact(db, attempt)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "folder name already exists") from exc
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def _readable_counts(
    session: AsyncSession, actor: User, folder_ids: list[uuid.UUID]
) -> dict[uuid.UUID, int]:
    """Documents per folder the caller can read (own docs under clearance)."""
    if not folder_ids:
        return {}
    rows = (
        await session.execute(
            select(Document.folder_id, func.count())
            .join(DocumentVersion, Document.current_version_id == DocumentVersion.id)
            .where(
                Document.owner_id == actor.id,
                Document.folder_id.in_(folder_ids),
                DocumentVersion.classification <= actor.clearance,
            )
            .group_by(Document.folder_id)
        )
    ).all()
    return {fid: count for fid, count in rows if fid is not None}


async def list_own(db: AsyncSession, actor: User) -> list[tuple[Folder, int]]:
    snapshot = audit.actor_kwargs(actor)
    owner_id = actor.id

    async def attempt(session: AsyncSession):
        folders = list(
            (
                await session.execute(
                    select(Folder)
                    .where(Folder.owner_id == owner_id)
                    .order_by(Folder.created_at, Folder.id)
                )
            )
            .scalars()
            .all()
        )
        counts = await _readable_counts(session, actor, [f.id for f in folders])
        await audit.append(
            session,
            action="folder.list",
            outcome="allowed",
            target_type="folder",
            **snapshot,
        )
        return [(f, counts.get(f.id, 0)) for f in folders]

    try:
        return await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def get(db: AsyncSession, actor: User, folder_id: uuid.UUID) -> Folder:
    folder = await _fetch_owned(db, actor, folder_id, "folder.read")
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession) -> Folder:
        fresh = await _owned_folder(session, folder_id, actor.id)
        if fresh is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        await audit.append(
            session,
            action="folder.read",
            outcome="allowed",
            target_type="folder",
            target_id=str(folder_id),
            **snapshot,
        )
        return fresh

    try:
        folder = await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    return folder


async def update(
    db: AsyncSession,
    actor: User,
    folder_id: uuid.UUID,
    *,
    name: str | None,
    classification: int | None,
) -> Folder:
    folder = await _fetch_owned(db, actor, folder_id, "folder.update")
    if classification is not None and classification > actor.clearance:
        await _deny(
            db,
            "folder.update",
            actor,
            "clearance",
            folder_id=folder.id,
            details={"classification": {"from": int(folder.classification), "to": classification}},
        )
    cleaned = _clean_name(name) if name is not None else None
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession) -> Folder:
        fresh = await _owned_folder(session, folder_id, actor.id)
        if fresh is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        details: dict = {}
        if cleaned is not None and cleaned != fresh.name:
            details["name"] = {"from": fresh.name, "to": cleaned}
            fresh.name = cleaned
            fresh.name_lower = cleaned.lower()
        if classification is not None and classification != int(fresh.classification):
            details["classification"] = {
                "from": int(fresh.classification),
                "to": classification,
            }
            fresh.classification = classification
        if details:
            fresh.updated_at = datetime.now(UTC)
        await session.flush()
        await audit.append(
            session,
            action="folder.update",
            outcome="allowed",
            target_type="folder",
            target_id=str(folder_id),
            details=details or None,
            **snapshot,
        )
        return fresh

    try:
        return await audit.transact(db, attempt)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "folder name already exists") from exc
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def delete(db: AsyncSession, actor: User, folder_id: uuid.UUID) -> None:
    await _fetch_owned(db, actor, folder_id, "folder.delete")
    # Count check runs before the write transaction so the audited denial
    # sees unexpired ORM state; the RESTRICT FK on documents.folder_id is
    # the authoritative backstop if a doc is filed concurrently.
    doc_count = (
        await db.execute(
            select(func.count()).select_from(Document).where(Document.folder_id == folder_id)
        )
    ).scalar_one()
    if doc_count:
        await _deny(
            db,
            "folder.delete",
            actor,
            "not_empty",
            folder_id=folder_id,
            status_code=status.HTTP_409_CONFLICT,
            details={"document_count": doc_count},
        )
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession):
        fresh = await _owned_folder(session, folder_id, actor.id)
        if fresh is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        await audit.append(
            session,
            action="folder.delete",
            outcome="allowed",
            target_type="folder",
            target_id=str(folder_id),
            details={"name": fresh.name, "classification": int(fresh.classification)},
            **snapshot,
        )
        await session.delete(fresh)
        await session.flush()

    try:
        await audit.transact(db, attempt)
    except IntegrityError:
        await _deny(
            db,
            "folder.delete",
            actor,
            "not_empty",
            folder_id=folder_id,
            status_code=status.HTTP_409_CONFLICT,
            message="folder is not empty",
        )
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def list_documents(
    db: AsyncSession,
    actor: User,
    folder_id: uuid.UUID,
    *,
    limit: int,
    offset: int,
) -> tuple[list[DocumentMeta], int]:
    """Readable documents in an owned folder; contents need folder clearance."""
    folder = await _fetch_owned(db, actor, folder_id, "folder.documents")
    if actor.clearance < folder.classification:
        await _deny(
            db,
            "folder.access",
            actor,
            "clearance",
            folder_id=folder.id,
            details={
                "reason": "insufficient_clearance",
                "folder_classification": int(folder.classification),
                "clearance": actor.clearance,
            },
        )
    snapshot = audit.actor_kwargs(actor)
    owner_id = actor.id
    clearance = actor.clearance

    async def attempt(session: AsyncSession):
        base = (
            select(Document)
            .join(DocumentVersion, Document.current_version_id == DocumentVersion.id)
            .where(
                Document.folder_id == folder_id,
                Document.owner_id == owner_id,
                DocumentVersion.classification <= clearance,
            )
        )
        total = (
            await session.execute(select(func.count()).select_from(base.subquery()))
        ).scalar_one()
        rows = (
            (
                await session.execute(
                    base.options(selectinload(Document.current_version))
                    .order_by(Document.created_at.desc(), Document.id)
                    .offset(offset)
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        await audit.append(
            session,
            action="folder.documents",
            outcome="allowed",
            target_type="folder",
            target_id=str(folder_id),
            **snapshot,
        )
        return [to_meta(d) for d in rows], total

    try:
        return await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
