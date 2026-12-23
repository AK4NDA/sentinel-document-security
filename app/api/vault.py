"""Vault browse endpoint (spec 0016)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core.database import get_db
from app.models import User, UserRole
from app.schemas.vault import VaultBrowseResponse
from app.services import vault as vault_service

router = APIRouter(prefix="/v1/vault", tags=["vault"])

OFFICER = UserRole.USER


@router.get("", response_model=VaultBrowseResponse)
async def browse_vault(
    classification: int | None = Query(default=None, ge=1, le=5),
    owner: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(require_role("document.browse", OFFICER)),
):
    return await vault_service.browse(
        db,
        actor,
        classification=classification,
        owner=owner,
        limit=limit,
        offset=offset,
    )
