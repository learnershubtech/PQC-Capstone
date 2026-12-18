"""SQLAlchemy ORM models. Phase 2: cryptographic asset inventory."""
from datetime import date, datetime, timezone

from sqlalchemy import Date, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Asset(Base):
    """One cryptographic asset (application/service and its crypto configuration).

    Score-style fields (data_lifetime, sensitivity, exposure, crypto_criticality,
    migration_complexity) are 0-100 values supplied by the asset owner/assessor.
    They are inputs to the Phase 3 risk engine, which is project-defined, not NIST-defined.
    """

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    application: Mapped[str] = mapped_column(String(200), index=True)
    business_unit: Mapped[str | None] = mapped_column(String(100), index=True)
    environment: Mapped[str] = mapped_column(String(32), index=True)
    owner: Mapped[str] = mapped_column(String(100), index=True)
    business_criticality: Mapped[str | None] = mapped_column(String(16))

    protocol: Mapped[str] = mapped_column(String(64), index=True)
    key_establishment: Mapped[str] = mapped_column(String(64), index=True)
    signature_algorithm: Mapped[str] = mapped_column(String(64), index=True)
    certificate_type: Mapped[str | None] = mapped_column(String(64))
    certificate_issuer: Mapped[str | None] = mapped_column(String(200))
    key_parameter_set: Mapped[str | None] = mapped_column(String(64))

    data_lifetime: Mapped[int] = mapped_column(Integer)
    sensitivity: Mapped[int] = mapped_column(Integer)
    exposure: Mapped[int] = mapped_column(Integer)
    crypto_criticality: Mapped[int] = mapped_column(Integer)
    migration_complexity: Mapped[int] = mapped_column(Integer)

    dependencies: Mapped[str | None] = mapped_column(Text)
    discovery_source: Mapped[str | None] = mapped_column(String(100))
    evidence_reference: Mapped[str | None] = mapped_column(String(500))
    assessment_date: Mapped[date | None] = mapped_column(Date)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, onupdate=_utcnow
    )
