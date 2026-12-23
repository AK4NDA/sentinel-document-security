"""Document upload, read, edit, delete behind the BLP policy (spec 0003)."""

import hashlib
import re
import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import (
    ClassificationLevel,
    Document,
    DocumentShare,
    DocumentVersion,
    Folder,
    User,
)
from app.schemas.documents import DocumentMeta, VersionListResponse, VersionMeta
from app.security.encryption import KEY_ID, KEY_VERSION
from app.services import audit, blob_store, step_up, text_extract

MAX_UPLOAD_BYTES = 25 * 1024 * 1024

ALLOWED_MIME_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}

_MIME_EXTENSIONS = {
    "application/pdf": ".pdf",
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "text/csv": ".csv",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ".docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ".xlsx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ".pptx",
}


def _normalize_mime(content_type: str | None) -> str:
    return (content_type or "").split(";")[0].strip().lower()


def check_upload(content: bytes, mime_type: str | None) -> str:
    """Size first (413), then mime allowlist (415). Returns normalized mime."""
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "file too large")
    normalized = _normalize_mime(mime_type)
    if normalized not in ALLOWED_MIME_TYPES:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "unsupported media type")
    return normalized


_UPLOAD_CHUNK = 1024 * 1024


async def read_capped(file: UploadFile) -> bytes:
    """Read an upload in chunks, rejecting past the cap before buffering it."""
    chunks: list[bytes] = []
    total = 0
    while chunk := await file.read(_UPLOAD_CHUNK):
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "file too large")
        chunks.append(chunk)
    return b"".join(chunks)


async def _audit_reject(
    db: AsyncSession,
    action: str,
    actor: User,
    file: UploadFile,
    status_code: int,
) -> None:
    reason = "too_large" if status_code == 413 else "unsupported_media_type"
    await audit.record_denial(
        db,
        action=action,
        actor=actor,
        reason=reason,
        target_type="document",
        details={"filename": file.filename or "upload"},
    )


def to_meta(doc: Document, viewer: User | None = None) -> DocumentMeta:
    version = doc.current_version
    if version is None:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "document has no version")
    return DocumentMeta(
        id=doc.id,
        title=doc.title,
        description=doc.description,
        owner_id=doc.owner_id,
        folder_id=doc.folder_id if viewer is None or doc.owner_id == viewer.id else None,
        classification=version.classification,
        created_at=doc.created_at,
        updated_at=doc.updated_at,
    )


async def _fetch_document(session: AsyncSession, doc_id: uuid.UUID) -> Document | None:
    result = await session.execute(
        select(Document)
        .options(selectinload(Document.current_version))
        .where(Document.id == doc_id)
    )
    return result.scalar_one_or_none()


async def _deny(
    db: AsyncSession,
    action: str,
    actor: User,
    reason: str,
    doc: Document | None = None,
    status_code: int = status.HTTP_403_FORBIDDEN,
    details: dict | None = None,
) -> None:
    await audit.record_denial(
        db,
        action=action,
        actor=actor,
        reason=reason,
        target_type="document" if doc else None,
        target_id=str(doc.id) if doc else None,
        details=details,
    )
    raise HTTPException(status_code, "forbidden" if status_code == 403 else "not found")


async def _active_share_id(
    session: AsyncSession, doc_id: uuid.UUID, user_id: uuid.UUID
) -> uuid.UUID | None:
    """Id of the caller's active share on the document, if any (spec 0009)."""
    return (
        await session.execute(
            select(DocumentShare.id).where(
                DocumentShare.document_id == doc_id,
                DocumentShare.user_id == user_id,
                DocumentShare.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()


async def _readable_document(
    db: AsyncSession, actor: User, doc_id: uuid.UUID, action: str
) -> tuple[Document, uuid.UUID | None]:
    """Fetch + read check; audits 404/403 denials. Caller must be officer.

    Returns the document plus the caller's active share id when one exists.
    An active share admits the read even when clearance fails (spec 0009).
    """
    doc = await _fetch_document(db, doc_id)
    if doc is None:
        await _deny(db, action, actor, "not_found", status_code=status.HTTP_404_NOT_FOUND)
    version = doc.current_version
    if version is None:
        await _deny(db, action, actor, "clearance", doc=doc)
    share_id = await _active_share_id(db, doc_id, actor.id)
    if actor.clearance < version.classification and share_id is None:
        await _deny(db, action, actor, "clearance", doc=doc)
    return doc, share_id


async def _share_audit_details(
    session: AsyncSession,
    doc_id: uuid.UUID,
    actor: User,
    *classifications: int,
) -> dict | None:
    """via_share/share_id audit details, recomputed in the append transaction.

    Set only when an active share exists and the caller's clearance alone
    would have denied one of the touched classifications (spec 0009 AC-2).
    """
    share_id = await _active_share_id(session, doc_id, actor.id)
    if share_id is not None and any(actor.clearance < c for c in classifications):
        return {"via_share": True, "share_id": str(share_id)}
    return None


async def _writable_folder(
    db: AsyncSession, actor: User, folder_id: uuid.UUID, action: str
) -> Folder:
    """Folder must exist, belong to the actor, and be at or below clearance."""
    folder = (await db.execute(select(Folder).where(Folder.id == folder_id))).scalar_one_or_none()
    if folder is None or folder.owner_id != actor.id:
        await _deny(
            db,
            action,
            actor,
            "not_owner_or_missing",
            status_code=status.HTTP_404_NOT_FOUND,
            details={"folder_id": str(folder_id)},
        )
    if actor.clearance < folder.classification:
        await _deny(
            db,
            action,
            actor,
            "clearance",
            details={
                "folder_id": str(folder_id),
                "folder_classification": int(folder.classification),
            },
        )
    return folder


async def upload(
    db: AsyncSession,
    actor: User,
    *,
    file: UploadFile,
    title: str,
    description: str | None,
    folder_id: uuid.UUID | None = None,
) -> Document:
    try:
        content = await read_capped(file)
        mime = check_upload(content, file.content_type)
    except HTTPException as exc:
        await _audit_reject(db, "document.upload", actor, file, exc.status_code)
        raise
    filename = file.filename or "upload"
    if folder_id is not None:
        await _writable_folder(db, actor, folder_id, "document.upload")
    digest, ciphertext = await blob_store.seal(content)
    search_text = await text_extract.extract_search_text(mime, content)
    snapshot = audit.actor_kwargs(actor)
    owner_id = actor.id
    clearance = actor.clearance

    async def attempt(session: AsyncSession) -> Document:
        doc = Document(title=title, description=description, owner_id=owner_id, folder_id=folder_id)
        session.add(doc)
        await session.flush()
        await blob_store.ensure(session, digest, ciphertext, KEY_ID, KEY_VERSION)
        version = DocumentVersion(
            document_id=doc.id,
            version_number=1,
            classification=clearance,
            content_sha256=digest,
            size_bytes=len(content),
            mime_type=mime,
            key_id=KEY_ID,
            key_version=KEY_VERSION,
            search_text=search_text,
            created_by=owner_id,
        )
        session.add(version)
        await session.flush()
        doc.current_version_id = version.id
        await session.flush()
        await audit.append(
            session,
            action="document.upload",
            outcome="allowed",
            target_type="document",
            target_id=str(doc.id),
            details={
                "filename": filename,
                "size_bytes": len(content),
                **({"folder_id": str(folder_id)} if folder_id else {}),
            },
            **snapshot,
        )
        return doc

    try:
        doc = await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    await db.refresh(doc, attribute_names=["current_version"])
    return doc


async def move(
    db: AsyncSession, actor: User, doc_id: uuid.UUID, folder_id: uuid.UUID | None
) -> Document:
    """File, move, or unfile a document; never creates a version (spec 0014)."""
    action = "document.move"
    doc = await _fetch_document(db, doc_id)
    if doc is None or doc.owner_id != actor.id:
        await _deny(
            db,
            action,
            actor,
            "not_owner_or_missing",
            doc=doc,
            status_code=status.HTTP_404_NOT_FOUND,
        )
    version = doc.current_version
    if version is None or actor.clearance < version.classification:
        await _deny(db, action, actor, "clearance", doc=doc)
    target_folder_id: uuid.UUID | None = None
    if folder_id is not None:
        folder = await _writable_folder(db, actor, folder_id, action)
        target_folder_id = folder.id
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession) -> Document:
        fresh = await _fetch_document(session, doc_id)
        if fresh is None:
            await session.rollback()
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        from_folder_id = fresh.folder_id
        fresh.folder_id = target_folder_id
        fresh.updated_at = datetime.now(UTC)
        await session.flush()
        await audit.append(
            session,
            action=action,
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details={
                "from_folder_id": str(from_folder_id) if from_folder_id else None,
                "to_folder_id": str(target_folder_id) if target_folder_id else None,
            },
            **snapshot,
        )
        return fresh

    try:
        doc = await audit.transact(db, attempt)
    except IntegrityError:
        await db.rollback()
        await audit.record_denial(
            db,
            action=action,
            actor=actor,
            reason="folder_missing",
            target_type="document",
            target_id=str(doc_id),
            details={"folder_id": str(target_folder_id) if target_folder_id else None},
        )
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found") from None
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    await db.refresh(doc, attribute_names=["current_version"])
    return doc


async def list_own(
    db: AsyncSession,
    actor: User,
    folder_filter: uuid.UUID | str | None = None,
) -> list[Document]:
    snapshot = audit.actor_kwargs(actor)
    owner_id = actor.id

    async def attempt(session: AsyncSession):
        stmt = (
            select(Document)
            .options(selectinload(Document.current_version))
            .where(Document.owner_id == owner_id)
        )
        if folder_filter == "none":
            stmt = stmt.where(Document.folder_id.is_(None))
        elif folder_filter is not None:
            stmt = stmt.where(Document.folder_id == folder_filter)
        rows = (
            (await session.execute(stmt.order_by(Document.created_at.desc(), Document.id)))
            .scalars()
            .all()
        )
        await audit.append(
            session,
            action="document.list",
            outcome="allowed",
            target_type="document",
            **snapshot,
        )
        return list(rows)

    try:
        return await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def read_meta(db: AsyncSession, actor: User, doc_id: uuid.UUID) -> DocumentMeta:
    doc, _ = await _readable_document(db, actor, doc_id, "document.read")
    version = doc.current_version
    assert version is not None
    doc_classification = int(version.classification)
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession) -> Document:
        fresh = await _fetch_document(session, doc_id)
        if fresh is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        share_details = await _share_audit_details(session, doc_id, actor, doc_classification)
        await audit.append(
            session,
            action="document.read",
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details=share_details,
            **snapshot,
        )
        return fresh

    try:
        doc = await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    return to_meta(doc, actor)


def _download_filename(title: str, mime_type: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", title).strip("._")[:100]
    if not safe:
        safe = "document"
    return safe + _MIME_EXTENSIONS.get(mime_type, "")


async def read_content(
    db: AsyncSession,
    actor: User,
    doc_id: uuid.UUID,
    *,
    grant_token: str | None = None,
) -> tuple[bytes, str, str]:
    """Returns (plaintext, filename, mime_type)."""
    doc, _ = await _readable_document(db, actor, doc_id, "document.download")
    version = doc.current_version
    assert version is not None
    doc_classification = int(version.classification)
    if doc_classification >= int(ClassificationLevel.SECRET):
        grant_state = await step_up.grant_status(db, actor, grant_token)
        if grant_state != "valid":
            await step_up.deny_with_challenge(
                db,
                actor,
                action="document.download",
                doc_id=doc_id,
                grant_state=grant_state,
            )
    snapshot = audit.actor_kwargs(actor)

    try:
        plaintext = await blob_store.load(db, version.content_sha256)
    except blob_store.BlobMissingError:
        plaintext = None
    if plaintext is None or hashlib.sha256(plaintext).hexdigest() != version.content_sha256:
        await audit.record_denial(
            db,
            action="document.download",
            actor=actor,
            reason="integrity_mismatch",
            target_type="document",
            target_id=str(doc.id),
        )
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "integrity check failed")

    async def attempt(session: AsyncSession):
        share_details = await _share_audit_details(session, doc_id, actor, doc_classification)
        await audit.append(
            session,
            action="document.download",
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details=share_details,
            **snapshot,
        )

    filename = _download_filename(doc.title, version.mime_type)
    mime = version.mime_type
    try:
        await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    return plaintext, filename, mime


async def edit(
    db: AsyncSession,
    actor: User,
    doc_id: uuid.UUID,
    *,
    file: UploadFile,
    title: str | None,
    description: str | None,
) -> Document:
    doc = await _fetch_document(db, doc_id)
    if doc is None or doc.owner_id != actor.id:
        await _deny(
            db,
            "document.edit",
            actor,
            "not_owner_or_missing",
            doc=doc,
            status_code=status.HTTP_404_NOT_FOUND,
        )
    version = doc.current_version
    if version is None or actor.clearance < version.classification:
        await _deny(db, "document.edit", actor, "clearance", doc=doc)
    try:
        content = await read_capped(file)
        mime = check_upload(content, file.content_type)
    except HTTPException as exc:
        await _audit_reject(db, "document.edit", actor, file, exc.status_code)
        raise
    filename = file.filename or "upload"
    digest, ciphertext = await blob_store.seal(content)
    search_text = await text_extract.extract_search_text(mime, content)
    snapshot = audit.actor_kwargs(actor)
    owner_id = actor.id
    clearance = actor.clearance

    async def attempt(session: AsyncSession) -> Document:
        doc = await _fetch_document(session, doc_id)
        if doc is None:
            await session.rollback()
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        max_version = (
            await session.execute(
                select(func.max(DocumentVersion.version_number)).where(
                    DocumentVersion.document_id == doc_id
                )
            )
        ).scalar_one()
        await blob_store.ensure(session, digest, ciphertext, KEY_ID, KEY_VERSION)
        new_version = DocumentVersion(
            document_id=doc_id,
            version_number=(max_version or 0) + 1,
            classification=clearance,
            content_sha256=digest,
            size_bytes=len(content),
            mime_type=mime,
            key_id=KEY_ID,
            key_version=KEY_VERSION,
            search_text=search_text,
            created_by=owner_id,
        )
        session.add(new_version)
        await session.flush()
        doc.current_version_id = new_version.id
        if title is not None:
            doc.title = title
        if description is not None:
            doc.description = description
        doc.updated_at = datetime.now(UTC)
        await session.flush()
        await audit.append(
            session,
            action="document.edit",
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details={
                "filename": filename,
                "size_bytes": len(content),
                "version_number": new_version.version_number,
            },
            **snapshot,
        )
        return doc

    try:
        doc = await audit.transact(db, attempt)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "version conflict") from exc
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    await db.refresh(doc, attribute_names=["current_version"])
    return doc


async def _fetch_version(
    session: AsyncSession, doc_id: uuid.UUID, version_number: int
) -> DocumentVersion | None:
    result = await session.execute(
        select(DocumentVersion).where(
            DocumentVersion.document_id == doc_id,
            DocumentVersion.version_number == version_number,
        )
    )
    return result.scalar_one_or_none()


async def list_versions(db: AsyncSession, actor: User, doc_id: uuid.UUID) -> VersionListResponse:
    """Versions at or below the caller's clearance, newest first (spec 0007).

    An active share lifts the per version clearance filter: the grantee sees
    every version of the shared document (spec 0009 AC-7).
    """
    doc, share_id = await _readable_document(db, actor, doc_id, "document.versions_list")
    current = doc.current_version
    assert current is not None
    doc_classification = int(current.classification)
    has_share = share_id is not None
    snapshot = audit.actor_kwargs(actor)
    clearance = actor.clearance
    current_id = doc.current_version_id

    async def attempt(session: AsyncSession) -> VersionListResponse:
        stmt = (
            select(DocumentVersion)
            .options(selectinload(DocumentVersion.created_by_user))
            .where(DocumentVersion.document_id == doc_id)
        )
        if not has_share:
            stmt = stmt.where(DocumentVersion.classification <= clearance)
        rows = (
            (await session.execute(stmt.order_by(DocumentVersion.version_number.desc())))
            .scalars()
            .all()
        )
        share_details = await _share_audit_details(session, doc_id, actor, doc_classification)
        await audit.append(
            session,
            action="document.versions_list",
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details=share_details,
            **snapshot,
        )
        return VersionListResponse(
            versions=[
                VersionMeta(
                    version_number=v.version_number,
                    classification=v.classification,
                    size_bytes=v.size_bytes,
                    mime_type=v.mime_type,
                    created_by=v.created_by_user.username,
                    created_at=v.created_at,
                    is_current=v.id == current_id,
                )
                for v in rows
            ]
        )

    try:
        return await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None


async def read_version_content(
    db: AsyncSession,
    actor: User,
    doc_id: uuid.UUID,
    version_number: int,
    *,
    grant_token: str | None = None,
) -> tuple[bytes, str, str]:
    """Returns (plaintext, filename, mime_type) for one historical version."""
    action = "document.version_download"
    doc, share_id = await _readable_document(db, actor, doc_id, action)
    current = doc.current_version
    assert current is not None
    doc_classification = int(current.classification)
    version = await _fetch_version(db, doc_id, version_number)
    if version is None:
        await _deny(
            db,
            action,
            actor,
            "not_found",
            doc=doc,
            status_code=status.HTTP_404_NOT_FOUND,
            details={"version_number": version_number},
        )
    version_classification = int(version.classification)
    if actor.clearance < version_classification and share_id is None:
        await _deny(
            db,
            action,
            actor,
            "clearance",
            doc=doc,
            details={"version_number": version_number},
        )
    if version_classification >= int(ClassificationLevel.SECRET):
        grant_state = await step_up.grant_status(db, actor, grant_token)
        if grant_state != "valid":
            await step_up.deny_with_challenge(
                db,
                actor,
                action=action,
                doc_id=doc_id,
                grant_state=grant_state,
                details={"version_number": version_number},
            )
    snapshot = audit.actor_kwargs(actor)

    try:
        plaintext = await blob_store.load(db, version.content_sha256)
    except blob_store.BlobMissingError:
        plaintext = None
    if plaintext is None or hashlib.sha256(plaintext).hexdigest() != version.content_sha256:
        await audit.record_denial(
            db,
            action=action,
            actor=actor,
            reason="integrity_mismatch",
            target_type="document",
            target_id=str(doc.id),
            details={"version_number": version_number},
        )
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "integrity check failed")

    async def attempt(session: AsyncSession):
        share_details = await _share_audit_details(
            session, doc_id, actor, doc_classification, version_classification
        )
        details = {"version_number": version_number, **(share_details or {})}
        await audit.append(
            session,
            action=action,
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details=details,
            **snapshot,
        )

    filename = _download_filename(doc.title, version.mime_type)
    mime = version.mime_type
    try:
        await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    return plaintext, filename, mime


async def restore(
    db: AsyncSession, actor: User, doc_id: uuid.UUID, version_number: int
) -> Document:
    """Append a new version copying the source row's content (spec 0007)."""
    action = "document.version_restore"
    doc = await _fetch_document(db, doc_id)
    if doc is None or doc.owner_id != actor.id:
        await _deny(
            db,
            action,
            actor,
            "not_owner_or_missing",
            doc=doc,
            status_code=status.HTTP_404_NOT_FOUND,
            details={"version_number": version_number},
        )
    version = doc.current_version
    if version is None or actor.clearance < version.classification:
        await _deny(
            db,
            action,
            actor,
            "clearance",
            doc=doc,
            details={"version_number": version_number},
        )
    source = await _fetch_version(db, doc_id, version_number)
    if source is None:
        await _deny(
            db,
            action,
            actor,
            "not_found",
            doc=doc,
            status_code=status.HTTP_404_NOT_FOUND,
            details={"version_number": version_number},
        )
    if actor.clearance < source.classification:
        await _deny(
            db,
            action,
            actor,
            "clearance",
            doc=doc,
            details={"version_number": version_number},
        )
    snapshot = audit.actor_kwargs(actor)
    src = {
        "id": source.id,
        "version_number": source.version_number,
        "content_sha256": source.content_sha256,
        "size_bytes": source.size_bytes,
        "mime_type": source.mime_type,
        "key_id": source.key_id,
        "key_version": source.key_version,
    }
    search_text = source.search_text
    if search_text is None:
        try:
            plaintext = await blob_store.load(db, src["content_sha256"])
            search_text = await text_extract.extract_search_text(src["mime_type"], plaintext)
        except Exception:
            search_text = None
    clearance = actor.clearance
    owner_id = actor.id

    async def attempt(session: AsyncSession) -> Document:
        doc = await _fetch_document(session, doc_id)
        if doc is None:
            await session.rollback()
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        if doc.current_version_id == src["id"]:
            await session.rollback()
            raise HTTPException(status.HTTP_409_CONFLICT, "version is already current")
        max_version = (
            await session.execute(
                select(func.max(DocumentVersion.version_number)).where(
                    DocumentVersion.document_id == doc_id
                )
            )
        ).scalar_one()
        new_version = DocumentVersion(
            document_id=doc_id,
            version_number=(max_version or 0) + 1,
            classification=clearance,
            content_sha256=src["content_sha256"],
            size_bytes=src["size_bytes"],
            mime_type=src["mime_type"],
            key_id=src["key_id"],
            key_version=src["key_version"],
            search_text=search_text,
            created_by=owner_id,
        )
        session.add(new_version)
        await session.flush()
        doc.current_version_id = new_version.id
        doc.updated_at = datetime.now(UTC)
        await session.flush()
        await audit.append(
            session,
            action=action,
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            details={
                "source_version_number": src["version_number"],
                "version_number": new_version.version_number,
            },
            **snapshot,
        )
        return doc

    try:
        doc = await audit.transact(db, attempt)
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "version conflict") from exc
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
    await db.refresh(doc, attribute_names=["current_version"])
    return doc


async def delete(db: AsyncSession, actor: User, doc_id: uuid.UUID) -> None:
    doc = await _fetch_document(db, doc_id)
    if doc is None or doc.owner_id != actor.id:
        await _deny(
            db,
            "document.delete",
            actor,
            "not_owner_or_missing",
            doc=doc,
            status_code=status.HTTP_404_NOT_FOUND,
        )
    snapshot = audit.actor_kwargs(actor)

    async def attempt(session: AsyncSession):
        doc = await _fetch_document(session, doc_id)
        if doc is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
        await audit.append(
            session,
            action="document.delete",
            outcome="allowed",
            target_type="document",
            target_id=str(doc_id),
            **snapshot,
        )
        await session.delete(doc)
        await session.flush()

    try:
        await audit.transact(db, attempt)
    except audit.AuditChainFork:
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from None
