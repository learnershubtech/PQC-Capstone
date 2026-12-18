"""SQLAlchemy ORM models. Phase 2: cryptographic asset inventory."""
from datetime import UTC, date, datetime

from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.encryption import EncryptedText


def _utcnow() -> datetime:
    return datetime.now(UTC)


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

    dependencies: Mapped[str | None] = mapped_column(EncryptedText("assets.dependencies"))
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
    description: Mapped[str] = mapped_column(EncryptedText("evidence.description"))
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


class PkiComponent(Base):
    """A CA in the enterprise PKI hierarchy (Root, Intermediate or Issuing)."""

    __tablename__ = "pki_components"

    id: Mapped[int] = mapped_column(primary_key=True)
    component_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32), index=True)
    parent_pk: Mapped[int | None] = mapped_column(ForeignKey("pki_components.id"), index=True)
    key_algorithm: Mapped[str] = mapped_column(String(64))
    signature_algorithm: Mapped[str] = mapped_column(String(64))
    key_storage: Mapped[str] = mapped_column(String(16))
    hsm_product: Mapped[str | None] = mapped_column(String(200))
    offline: Mapped[bool] = mapped_column(Boolean, default=False)
    crl_published: Mapped[bool] = mapped_column(Boolean, default=False)
    ocsp_available: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(16), default="Active")
    not_before: Mapped[date] = mapped_column(Date)
    not_after: Mapped[date] = mapped_column(Date)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PqcReadinessRecord(Base):
    """Append-only evidence of one PQC-readiness dimension for one CA. Latest record wins."""

    __tablename__ = "pqc_readiness_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    component_pk: Mapped[int] = mapped_column(ForeignKey("pki_components.id"), index=True)
    dimension: Mapped[str] = mapped_column(String(48))
    status: Mapped[str] = mapped_column(String(24))
    evidence_reference: Mapped[str | None] = mapped_column(String(500))
    recorded_by: Mapped[str] = mapped_column(String(200))
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CertificateProfile(Base):
    """Certificate template/profile offered by an issuing CA."""

    __tablename__ = "certificate_profiles"

    id: Mapped[int] = mapped_column(primary_key=True)
    profile_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(200))
    issuer_pk: Mapped[int] = mapped_column(ForeignKey("pki_components.id"), index=True)
    purpose: Mapped[str] = mapped_column(String(64))
    key_algorithm: Mapped[str] = mapped_column(String(64))
    signature_algorithm: Mapped[str] = mapped_column(String(64))
    validity_days: Mapped[int] = mapped_column(Integer)
    auto_enrolment: Mapped[bool] = mapped_column(Boolean, default=False)


class Certificate(Base):
    """Certificate METADATA only (no certificate bodies or private keys are ever stored)."""

    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("issuer_pk", "serial", name="uq_cert_issuer_serial"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    serial: Mapped[str] = mapped_column(String(64))
    subject: Mapped[str] = mapped_column(String(300))
    issuer_pk: Mapped[int] = mapped_column(ForeignKey("pki_components.id"), index=True)
    profile_pk: Mapped[int | None] = mapped_column(ForeignKey("certificate_profiles.id"))
    asset_pk: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), index=True)
    key_algorithm: Mapped[str] = mapped_column(String(64))
    signature_algorithm: Mapped[str] = mapped_column(String(64))
    not_before: Mapped[date] = mapped_column(Date)
    not_after: Mapped[date] = mapped_column(Date)
    status: Mapped[str] = mapped_column(String(16), default="Active")
    revoked_on: Mapped[date | None] = mapped_column(Date)
    revocation_reason: Mapped[str | None] = mapped_column(String(100))


class TrustRelationship(Base):
    """A CA being trusted by a trust store / client population."""

    __tablename__ = "trust_relationships"

    id: Mapped[int] = mapped_column(primary_key=True)
    component_pk: Mapped[int] = mapped_column(ForeignKey("pki_components.id"), index=True)
    trust_store: Mapped[str] = mapped_column(String(200))
    scope: Mapped[str] = mapped_column(String(200))
    distribution_method: Mapped[str] = mapped_column(String(200))
    evidence_reference: Mapped[str | None] = mapped_column(String(500))


class KnowledgeDocument(Base):
    """A document in the RAG knowledge base. Only status='approved' documents are ever retrieved."""

    __tablename__ = "knowledge_documents"

    id: Mapped[int] = mapped_column(primary_key=True)
    doc_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(300))
    source_type: Mapped[str] = mapped_column(String(32))
    source_ref: Mapped[str] = mapped_column(String(500))
    content_sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), index=True)  # pending | quarantined | approved | rejected
    scan_findings_json: Mapped[str] = mapped_column(Text, default="[]")
    submitted_by: Mapped[str] = mapped_column(String(200))
    decided_by: Mapped[str | None] = mapped_column(String(200))
    decision_note: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"

    id: Mapped[int] = mapped_column(primary_key=True)
    doc_pk: Mapped[int] = mapped_column(ForeignKey("knowledge_documents.id"), index=True)
    ordinal: Mapped[int] = mapped_column(Integer)
    heading: Mapped[str] = mapped_column(String(300))
    text: Mapped[str] = mapped_column(EncryptedText("knowledge_chunks.text"))


class AiRecommendation(Base):
    """An AI-assisted (or rule-based) recommendation. ALWAYS starts as pending_review; a human decides."""

    __tablename__ = "ai_recommendations"

    id: Mapped[int] = mapped_column(primary_key=True)
    rec_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    asset_pk: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)  # pending_review | approved | rejected | guardrail_failed
    requested_provider: Mapped[str] = mapped_column(String(32))
    provider: Mapped[str] = mapped_column(String(32))
    model: Mapped[str | None] = mapped_column(String(100))
    is_llm: Mapped[bool] = mapped_column(Boolean)
    fallback_reason: Mapped[str | None] = mapped_column(String(300))
    context_sha256: Mapped[str] = mapped_column(String(64))
    content_json: Mapped[str] = mapped_column(EncryptedText("ai_recommendations.content_json"))
    guardrail_json: Mapped[str] = mapped_column(EncryptedText("ai_recommendations.guardrail_json"))
    retrieved_chunk_ids_json: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[str] = mapped_column(String(200))
    decided_by: Mapped[str | None] = mapped_column(String(200))
    decision_note: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditCheckpoint(Base):
    """A signed statement of the audit chain head at a point in time (signature by an ML-DSA-65 key held OUTSIDE the DB)."""

    __tablename__ = "audit_checkpoints"

    id: Mapped[int] = mapped_column(primary_key=True)
    head_seq: Mapped[int] = mapped_column(Integer, index=True)
    head_hash: Mapped[str] = mapped_column(String(64))
    payload_json: Mapped[str] = mapped_column(Text)
    signature_b64: Mapped[str] = mapped_column(Text)
    key_id: Mapped[str] = mapped_column(String(32))
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AssetDependency(Base):
    """Directed edge: `from_asset` DEPENDS ON `to_asset` (a change to, or failure of, `to_asset` can affect `from_asset`)."""

    __tablename__ = "asset_dependencies"
    __table_args__ = (UniqueConstraint("from_pk", "to_pk", "kind", name="uq_asset_dependency"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    from_pk: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    to_pk: Mapped[int] = mapped_column(ForeignKey("assets.id"), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    note: Mapped[str | None] = mapped_column(String(200))
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
