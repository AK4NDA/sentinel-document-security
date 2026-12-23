"""Classified document endpoints (officer role only)."""

import uuid
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import limiter
from app.api.deps import require_role
from app.core.config import get_settings
from app.core.database import get_db
from app.models import User, UserRole
from app.schemas.documents import (
    DocumentListResponse,
    DocumentMeta,
    DocumentMoveRequest,
    SearchResponse,
    VersionListResponse,
)
from app.schemas.shares import ShareCreateRequest, ShareListResponse, ShareOut
from app.services import documents as documents_service
from app.services import search as search_service
from app.services import shares as shares_service

router = APIRouter(prefix="/v1/documents", tags=["documents"])

OFFICER = UserRole.USER


def _search_limit():
    settings = get_settings()
    return settings.rate_limit_search if settings.rate_limit_enabled else "1000000/minute"


@router.post("", response_model=DocumentMeta, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    title: str = Form(..., min_length=1, max_length=300),
    description: str | None = Form(default=None, max_length=2000),
    folder_id: uuid.UUID | None = Form(default=None),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.upload", OFFICER)),
):
    doc = await documents_service.upload(
        db,
        actor,
        file=file,
        title=title,
        description=description,
        folder_id=folder_id,
    )
    return documents_service.to_meta(doc)


@router.get("", response_model=DocumentListResponse)
async def list_documents(
    folder_id: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.list", OFFICER)),
):
    folder_filter: uuid.UUID | str | None = None
    if folder_id is not None:
        if folder_id == "none":
            folder_filter = "none"
        else:
            try:
                folder_filter = uuid.UUID(folder_id)
            except ValueError:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_ENTITY, "invalid folder_id"
                ) from None
    docs = await documents_service.list_own(db, actor, folder_filter)
    return DocumentListResponse(documents=[documents_service.to_meta(d) for d in docs])


@router.get("/search", response_model=SearchResponse)
@limiter.limit(_search_limit)
async def search_documents(
    request: Request,
    q: str = Query(min_length=1, max_length=200),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.search", OFFICER)),
):
    if not search_service.tokenize(q):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "query has no terms")
    metas, total = await search_service.search(db, actor, q=q, limit=limit, offset=offset)
    return SearchResponse(documents=metas, total=total, limit=limit, offset=offset)


@router.patch("/{doc_id}", response_model=DocumentMeta)
async def move_document(
    doc_id: uuid.UUID,
    body: DocumentMoveRequest,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.move", OFFICER)),
):
    doc = await documents_service.move(db, actor, doc_id, body.folder_id)
    return documents_service.to_meta(doc)


@router.get("/{doc_id}", response_model=DocumentMeta)
async def get_document(
    doc_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.read", OFFICER)),
):
    return await documents_service.read_meta(db, actor, doc_id)


@router.get("/{doc_id}/content")
async def get_document_content(
    doc_id: uuid.UUID,
    x_step_up_grant: Annotated[str | None, Header()] = None,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.download", OFFICER)),
):
    plaintext, filename, mime = await documents_service.read_content(
        db, actor, doc_id, grant_token=x_step_up_grant
    )
    return Response(
        content=plaintext,
        media_type=mime,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(plaintext)),
        },
    )


@router.post(
    "/{doc_id}/versions",
    response_model=DocumentMeta,
    status_code=status.HTTP_201_CREATED,
)
async def create_version(
    doc_id: uuid.UUID,
    file: UploadFile = File(...),
    title: str | None = Form(default=None, max_length=300),
    description: str | None = Form(default=None, max_length=2000),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.edit", OFFICER)),
):
    doc = await documents_service.edit(
        db,
        actor,
        doc_id,
        file=file,
        title=title,
        description=description,
    )
    return documents_service.to_meta(doc)


@router.get("/{doc_id}/versions", response_model=VersionListResponse)
async def list_versions(
    doc_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.versions_list", OFFICER)),
):
    return await documents_service.list_versions(db, actor, doc_id)


@router.get("/{doc_id}/versions/{version_number}/content")
async def get_version_content(
    doc_id: uuid.UUID,
    version_number: int = Path(ge=1),
    x_step_up_grant: Annotated[str | None, Header()] = None,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.version_download", OFFICER)),
):
    plaintext, filename, mime = await documents_service.read_version_content(
        db, actor, doc_id, version_number, grant_token=x_step_up_grant
    )
    return Response(
        content=plaintext,
        media_type=mime,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Content-Length": str(len(plaintext)),
        },
    )


@router.post(
    "/{doc_id}/versions/{version_number}/restore",
    response_model=DocumentMeta,
    status_code=status.HTTP_201_CREATED,
)
async def restore_version(
    doc_id: uuid.UUID,
    version_number: int = Path(ge=1),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.version_restore", OFFICER)),
):
    doc = await documents_service.restore(db, actor, doc_id, version_number)
    return documents_service.to_meta(doc)


@router.get("/{doc_id}/shares", response_model=ShareListResponse)
async def list_document_shares(
    doc_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.shares_list", OFFICER)),
):
    rows = await shares_service.list_shares(db, actor, doc_id, path=request.url.path)
    return ShareListResponse(shares=[shares_service.to_share_out(s) for s in rows])


@router.post("/{doc_id}/shares", response_model=ShareOut)
async def grant_document_share(
    doc_id: uuid.UUID,
    body: ShareCreateRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.share_grant", OFFICER)),
):
    share, created = await shares_service.grant(db, actor, doc_id, body.user_id)
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return shares_service.to_share_out(share)


@router.delete("/{doc_id}/shares/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_document_share(
    doc_id: uuid.UUID,
    user_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.share_revoke", OFFICER)),
):
    await shares_service.revoke(db, actor, doc_id, user_id)


@router.delete("/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_document(
    doc_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.delete", OFFICER)),
):
    await documents_service.delete(db, actor, doc_id)
