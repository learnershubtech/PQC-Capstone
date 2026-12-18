"""SQLAlchemy ORM models. Phase 2: cryptographic asset inventory."""
from datetime import date, datetime, timezone

from sqlalchemy import Date, DateTime, Float, ForeignKey, Integer, String, Text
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


class RiskAssessment(Base):
    """Immutable record of one risk assessment (history is append-only)."""

    __tablename__ = "risk_assessments"

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_pk: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    score: Mapped[float] = mapped_column(Float)
    category: Mapped[str] = mapped_column(String(16), index=True)
    explanation: Mapped[str] = mapped_column(Text)
    migration_complexity: Mapped[int] = mapped_column(Integer)
    complexity_band: Mapped[str] = mapped_column(String(16))
    recommended_action: Mapped[str] = mapped_column(Text)
    # Snapshot of inputs and model parameters so any score can be reproduced later.
    inputs_json: Mapped[str] = mapped_column(Text)
    model_version: Mapped[str] = mapped_column(String(32))
    assessed_by: Mapped[str] = mapped_column(String(200))
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AuditEvent(Base):
    """Append-only, hash-chained audit record (tamper-EVIDENT, not tamper-proof).

    hash = SHA-256(prev_hash + canonical JSON of the event). See docs/audit-and-policy.md for limits.
    """

    __tablename__ = "audit_events"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    occurred_at: Mapped[str] = mapped_column(String(40))  # ISO-8601 UTC, stored as text for stable hashing
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(64), index=True)
    entity_type: Mapped[str] = mapped_column(String(32))
    entity_id: Mapped[str] = mapped_column(String(200))
    details_json: Mapped[str] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class Evidence(Base):
    """A REFERENCE to evidence held elsewhere (ticket, scan report, config export). Not the file itself."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_pk: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    reference: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(String(500))
    content_sha256: Mapped[str | None] = mapped_column(String(64))  # submitter-supplied, not verified by us
    submitted_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PolicySetting(Base):
    """Governed configuration values (changes are audited)."""

    __tablename__ = "policy_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(200))
    changed_by: Mapped[str] = mapped_column(String(200))
    approval_reference: Mapped[str | None] = mapped_column(String(500))
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
