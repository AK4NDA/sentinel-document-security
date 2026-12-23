"""Vault browse: the caller's full readable set (spec 0016).

The visible set mirrors ``_readable_document`` in services/documents.py:
a document appears when its current version classification is at or below
the caller's clearance or an active ``document_shares`` row exists for the
caller. Documents without a current version never join, matching read
denial. Keep this predicate aligned with that check.
"""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Document, DocumentShare, DocumentVersion, User
from app.schemas.vault import VaultBrowseResponse, VaultDocument
from app.services import audit

BROWSE_ACTION = "document.browse"
BROWSE_PATH = "/v1/vault"


def _readable_query(actor: User) -> Select:
    """Documents the actor may read, with owner name, classification, and share flag."""
    return (
        select(Document, User.username, DocumentVersion.classification, DocumentShare.id)
        .join(User, User.id == Document.owner_id)
        .join(DocumentVersion, DocumentVersion.id == Document.current_version_id)
        .outerjoin(
            DocumentShare,
            and_(
                DocumentShare.document_id == Document.id,
                DocumentShare.user_id == actor.id,
                DocumentShare.revoked_at.is_(None),
            ),
        )
        .where(
            or_(
                DocumentVersion.classification <= actor.clearance,
                DocumentShare.id.is_not(None),
            )
        )
    )


async def _resolve_owner(session: AsyncSession, owner: str) -> uuid.UUID | None:
    """Username to user id, case insensitive; None means no such user."""
    return (
        await session.execute(select(User.id).where(func.lower(User.username) == owner.lower()))
    ).scalar_one_or_none()


def _to_vault_document(
    doc: Document,
    owner_username: str,
    classification: int,
    share_id: uuid.UUID | None,
    actor: User,
) -> VaultDocument:
    is_owner = doc.owner_id == actor.id
    if is_owner:
        access = "own"
    elif share_id is not None and actor.clearance < classification:
        access = "shared"
    else:
        access = "clearance"
    return VaultDocument(
        id=doc.id,
        title=doc.title,
        description=doc.description,
        owner_id=doc.owner_id,
        owner_username=owner_username,
        classification=classification,
        is_owner=is_owner,
        access=access,
        folder_id=doc.folder_id if is_owner else None,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


async def browse(
    db: AsyncSession,
    actor: User,
    *,
    classification: int | None,
    owner: str | None,
    limit: int,
    offset: int,
) -> VaultBrowseResponse:
    """One page of the actor's readable set plus the unfiltered total."""
    owner_id: uuid.UUID | None = None
    owner_matched = owner is None
    if owner is not None:
        owner_id = await _resolve_owner(db, owner)
        owner_matched = owner_id is not None

    documents: list[VaultDocument] = []
    total = 0
    if owner_matched:
        stmt = _readable_query(actor)
        if classification is not None:
            stmt = stmt.where(DocumentVersion.classification == classification)
        if owner_id is not None:
            stmt = stmt.where(Document.owner_id == owner_id)

        count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
        total = (await db.execute(count_stmt)).scalar_one()

        rows = (
            await db.execute(
                stmt.order_by(Document.updated_at.desc(), Document.id).limit(limit).offset(offset)
            )
        ).all()
        documents = [
            _to_vault_document(doc, username, doc_classification, share_id, actor)
            for doc, username, doc_classification, share_id in rows
        ]

    response = VaultBrowseResponse(documents=documents, total=total, limit=limit, offset=offset)
    snapshot = audit.actor_kwargs(actor)
    details = {
        "classification": classification,
        "owner": owner,
        "total": total,
    }

    async def attempt(session: AsyncSession) -> VaultBrowseResponse:
        await audit.append(
            session,
            action=BROWSE_ACTION,
            outcome="allowed",
            target_type="endpoint",
            target_id=BROWSE_PATH,
            details=details,
            **snapshot,
        )
        return response

    try:
        return await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
