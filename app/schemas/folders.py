import uuid
from datetime import datetime

from pydantic import BaseModel, Field, model_validator

from app.models import ClassificationLevel
from app.schemas.documents import DocumentMeta


class FolderCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    classification: ClassificationLevel


class FolderUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    classification: ClassificationLevel | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self):
        if self.name is None and self.classification is None:
            raise ValueError("at least one of name or classification is required")
        return self


class FolderOut(BaseModel):
    id: uuid.UUID
    name: str
    classification: ClassificationLevel
    created_at: datetime
    updated_at: datetime
    document_count: int | None = None


class FolderListResponse(BaseModel):
    folders: list[FolderOut]


class FolderDocumentsResponse(BaseModel):
    documents: list[DocumentMeta]
    total: int
    limit: int
    offset: int
