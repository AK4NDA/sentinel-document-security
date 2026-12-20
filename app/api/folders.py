"""Personal folder endpoints (officer role only, spec 0014)."""

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core.database import get_db
from app.models import User, UserRole
from app.schemas.folders import (
    FolderCreate,
    FolderDocumentsResponse,
    FolderListResponse,
    FolderOut,
    FolderUpdate,
)
from app.services import folders as folders_service

router = APIRouter(prefix="/v1/folders", tags=["folders"])

OFFICER = UserRole.USER


def _to_out(folder, document_count: int | None = None) -> FolderOut:
    return FolderOut(
        id=folder.id,
        name=folder.name,
        classification=folder.classification,
        created_at=folder.created_at,
        updated_at=folder.updated_at,
        document_count=document_count,
    )


@router.get("", response_model=FolderListResponse)
async def list_folders(
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("folder.list", OFFICER)),
):
    rows = await folders_service.list_own(db, actor)
    return FolderListResponse(folders=[_to_out(f, count) for f, count in rows])


@router.post("", response_model=FolderOut, status_code=status.HTTP_201_CREATED)
async def create_folder(
    body: FolderCreate,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("folder.create", OFFICER)),
):
    folder = await folders_service.create(
        db, actor, name=body.name, classification=int(body.classification)
    )
    return _to_out(folder)


@router.get("/{folder_id}", response_model=FolderOut)
async def get_folder(
    folder_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("folder.read", OFFICER)),
):
    folder = await folders_service.get(db, actor, folder_id)
    return _to_out(folder)


@router.get("/{folder_id}/documents", response_model=FolderDocumentsResponse)
async def list_folder_documents(
    folder_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("folder.documents", OFFICER)),
):
    metas, total = await folders_service.list_documents(
        db, actor, folder_id, limit=limit, offset=offset
    )
    return FolderDocumentsResponse(documents=metas, total=total, limit=limit, offset=offset)


@router.patch("/{folder_id}", response_model=FolderOut)
async def update_folder(
    folder_id: uuid.UUID,
    body: FolderUpdate,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("folder.update", OFFICER)),
):
    folder = await folders_service.update(
        db,
        actor,
        folder_id,
        name=body.name,
        classification=int(body.classification) if body.classification is not None else None,
    )
    return _to_out(folder)


@router.delete("/{folder_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_folder(
    folder_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("folder.delete", OFFICER)),
):
    await folders_service.delete(db, actor, folder_id)
