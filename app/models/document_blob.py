from datetime import datetime

from sqlalchemy import LargeBinary, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base
from app.models.common import created_at


class DocumentBlob(Base):
    """AES-GCM ciphertext for document content, deduped by plaintext hash (spec 0015)."""

    __tablename__ = "document_blobs"

    content_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    key_id: Mapped[str | None] = mapped_column(String(64))
    key_version: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = created_at()
