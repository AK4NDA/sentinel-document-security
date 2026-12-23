import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.models import ClassificationLevel


class VaultDocument(BaseModel):
    id: uuid.UUID
    title: str
    description: str | None
    owner_id: uuid.UUID
    owner_username: str
    classification: ClassificationLevel
    is_owner: bool
    access: Literal["own", "shared", "clearance"]
    folder_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime


class VaultBrowseResponse(BaseModel):
    documents: list[VaultDocument]
    total: int
    limit: int
    offset: int
