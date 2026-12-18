"""Pydantic schemas: the validation boundary for all inventory input."""
from datetime import date, datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

# Spreadsheet applications treat cells starting with these characters as formulas.
# Rejecting them on text fields prevents CSV/formula injection when data is exported later.
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

Score = Annotated[int, Field(ge=0, le=100)]
ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class Environment(str, Enum):
    production = "Production"
    pre_production = "Pre-Production"
    test = "Test"
    development = "Development"


class Criticality(str, Enum):
    low = "Low"
    medium = "Medium"
    high = "High"
    critical = "Critical"


class AssetBase(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9._-]{1,64}$")]
    application: ShortText
    environment: Environment
    owner: ShortText
    business_unit: ShortText | None = None
    business_criticality: Criticality | None = None
    protocol: ShortText
    key_establishment: ShortText
    signature_algorithm: ShortText
    certificate_type: ShortText | None = None
    certificate_issuer: ShortText | None = None
    key_parameter_set: ShortText | None = None
    data_lifetime: Score
    sensitivity: Score
    exposure: Score
    crypto_criticality: Score
    migration_complexity: Score
    dependencies: Annotated[str, StringConstraints(max_length=2000)] | None = None
    discovery_source: ShortText | None = None
    evidence_reference: Annotated[str, StringConstraints(max_length=500)] | None = None
    assessment_date: date | None = None

    @field_validator(
        "application", "owner", "business_unit", "protocol", "key_establishment",
        "signature_algorithm", "certificate_type", "certificate_issuer", "key_parameter_set",
        "dependencies", "discovery_source", "evidence_reference",
    )
    @classmethod
    def no_formula_injection(cls, value: str | None) -> str | None:
        if value is not None and value.startswith(FORMULA_PREFIXES):
            raise ValueError("text must not start with =, +, -, @, tab or carriage return")
        return value


class AssetCreate(AssetBase):
    pass


class AssetRead(AssetBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


class RowError(BaseModel):
    row: int
    errors: list[str]


class ImportResult(BaseModel):
    imported: int
    errors: list[RowError]


class AssessmentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    asset_id: str
    score: float
    category: str
    explanation: str
    migration_complexity: int
    complexity_band: str
    recommended_action: str
    model_version: str
    assessed_by: str
    assessed_at: datetime


class RankedAsset(BaseModel):
    rank: int
    asset_id: str
    application: str
    environment: str
    score: float
    category: str
    migration_complexity: int
    complexity_band: str
    recommended_action: str


class RiskSummary(BaseModel):
    total_assets: int
    assessed_assets: int
    by_category: dict[str, int]
    average_score: float | None
    highest_risk: list[RankedAsset]
    note: str = (
        "Weights and thresholds are project-defined prioritisation assumptions, not NIST requirements."
    )


class AuditEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    seq: int
    occurred_at: str
    actor: str
    action: str
    entity_type: str
    entity_id: str
    details_json: str
    prev_hash: str
    hash: str


class AuditVerification(BaseModel):
    valid: bool
    events_checked: int
    head_seq: int
    head_hash: str
    first_broken_seq: int | None = None
    reason: str | None = None
    limitations: str = (
        "A hash chain is tamper-evident only. Someone who can rewrite the whole database can recompute "
        "every hash. Store the head (seq, hash) in an external trusted system and pass it back here "
        "(expected_head_seq / expected_head_hash) to detect rewriting or truncation."
    )


class PolicyEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,64}$")] | None = None
    profile: Annotated[str, StringConstraints(max_length=8)]
    environment: Environment
    key_establishment: Annotated[str, StringConstraints(max_length=64)] | None = None
    signature_algorithm: Annotated[str, StringConstraints(max_length=64)] | None = None
    current_key_establishment: Annotated[str, StringConstraints(max_length=64)] | None = None
    current_signature_algorithm: Annotated[str, StringConstraints(max_length=64)] | None = None


class PolicyDecision(BaseModel):
    allowed: bool
    profile: str
    reasons: list[str]
    required_evidence: list[str]
    audit_seq: int


class ProductionPqcChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    approval_reference: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=500)]


class EvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
    description: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]
    content_sha256: Annotated[str, StringConstraints(pattern=r"^[A-Fa-f0-9]{64}$")] | None = None

    @field_validator("reference", "description")
    @classmethod
    def no_formula_injection(cls, value: str) -> str:
        if value.startswith(FORMULA_PREFIXES):
            raise ValueError("text must not start with =, +, -, @, tab or carriage return")
        return value


class EvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    reference: str
    description: str
    content_sha256: str | None
    submitted_by: str
    created_at: datetime


# ------------------------------ PKI (Phase 5) ------------------------------
class CaKind(str, Enum):
    root = "Root CA"
    intermediate = "Intermediate CA"
    issuing = "Issuing CA"


class KeyStorage(str, Enum):
    hsm = "HSM"
    software = "Software"
    cloud_kms = "Cloud KMS"
    unknown = "Unknown"


class ComponentStatus(str, Enum):
    active = "Active"
    planned = "Planned"
    retired = "Retired"


class CertStatus(str, Enum):
    active = "Active"
    revoked = "Revoked"


class Dimension(str, Enum):
    cert_algorithm = "pqc_certificate_algorithm"
    profile_format = "certificate_profile_format"
    ca_signing = "ca_signing_capability"
    client_server = "client_server_support"
    trust_chain = "trust_chain_interoperability"
    key_storage = "key_storage_hsm_support"


class ReadinessStatus(str, Enum):
    unknown = "Unknown"
    not_supported = "Not supported"
    untested = "Supported - untested"
    validated = "Validated"


Id64 = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[A-Za-z0-9._-]{1,64}$")]
Algo = Annotated[str, StringConstraints(strip_whitespace=True, min_length=2, max_length=64)]
Name200 = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Ref500 = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)]


def _no_formula(value):
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        raise ValueError("text must not start with =, +, -, @, tab or carriage return")
    return value


class PkiBase(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PkiComponentCreate(PkiBase):
    component_id: Id64
    name: Name200
    kind: CaKind
    parent_component_id: Id64 | None = None
    key_algorithm: Algo
    signature_algorithm: Algo
    key_storage: KeyStorage = KeyStorage.unknown
    hsm_product: Name200 | None = None
    offline: bool = False
    crl_published: bool = False
    ocsp_available: bool = False
    status: ComponentStatus = ComponentStatus.active
    not_before: date
    not_after: date

    _clean = field_validator("name", "key_algorithm", "signature_algorithm", "hsm_product")(_no_formula)

    @model_validator(mode="after")
    def _check(self):
        if self.not_after <= self.not_before:
            raise ValueError("not_after must be after not_before")
        if self.kind == CaKind.root and self.parent_component_id:
            raise ValueError("a Root CA cannot have a parent")
        if self.kind != CaKind.root and not self.parent_component_id:
            raise ValueError("Intermediate and Issuing CAs need a parent_component_id")
        return self


class PkiComponentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    component_id: str
    name: str
    kind: str
    key_algorithm: str
    signature_algorithm: str
    key_storage: str
    hsm_product: str | None
    offline: bool
    crl_published: bool
    ocsp_available: bool
    status: str
    not_before: date
    not_after: date
    parent_component_id: str | None = None


class ProfileCreate(PkiBase):
    profile_id: Id64
    name: Name200
    issuer_component_id: Id64
    purpose: Name200
    key_algorithm: Algo
    signature_algorithm: Algo
    validity_days: Annotated[int, Field(ge=1, le=36500)]
    auto_enrolment: bool = False

    _clean = field_validator("name", "purpose", "key_algorithm", "signature_algorithm")(_no_formula)


class ProfileRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    profile_id: str
    name: str
    purpose: str
    key_algorithm: str
    signature_algorithm: str
    validity_days: int
    auto_enrolment: bool
    issuer_component_id: str | None = None


class CertificateCreate(PkiBase):
    serial: Id64
    subject: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    issuer_component_id: Id64
    profile_id: Id64 | None = None
    asset_id: Id64 | None = None
    key_algorithm: Algo
    signature_algorithm: Algo
    not_before: date
    not_after: date
    status: CertStatus = CertStatus.active
    revoked_on: date | None = None
    revocation_reason: Annotated[str, StringConstraints(max_length=100)] | None = None

    _clean = field_validator("subject", "key_algorithm", "signature_algorithm", "revocation_reason")(_no_formula)

    @model_validator(mode="after")
    def _check(self):
        if self.not_after <= self.not_before:
            raise ValueError("not_after must be after not_before")
        if self.status == CertStatus.revoked and not (self.revoked_on and self.revocation_reason):
            raise ValueError("revoked certificates need revoked_on and revocation_reason")
        return self


class CertificateRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    serial: str
    subject: str
    key_algorithm: str
    signature_algorithm: str
    not_before: date
    not_after: date
    status: str
    revoked_on: date | None
    revocation_reason: str | None
    issuer_component_id: str | None = None
    asset_id: str | None = None
    profile_id: str | None = None


class TrustCreate(PkiBase):
    trust_store: Name200
    scope: Name200
    distribution_method: Name200
    evidence_reference: Ref500 | None = None

    _clean = field_validator("trust_store", "scope", "distribution_method", "evidence_reference")(_no_formula)


class TrustRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    trust_store: str
    scope: str
    distribution_method: str
    evidence_reference: str | None


class ReadinessCreate(PkiBase):
    dimension: Dimension
    status: ReadinessStatus
    evidence_reference: Ref500 | None = None

    _clean = field_validator("evidence_reference")(_no_formula)

    @model_validator(mode="after")
    def _evidence(self):
        if self.status in (ReadinessStatus.untested, ReadinessStatus.validated) and not self.evidence_reference:
            raise ValueError("'Supported - untested' and 'Validated' require an evidence_reference")
        return self


class Finding(BaseModel):
    severity: str
    subject_type: str
    subject_id: str
    rule: str
    message: str


class ReadinessCell(BaseModel):
    status: str
    evidence_reference: str | None = None


class ComponentAssessment(BaseModel):
    component_id: str
    name: str
    kind: str
    chain: list[str]
    pqc_readiness: dict[str, ReadinessCell]
    pqc_overall: str
    certificates_issued: int
    dependent_assets: list[str]
    descendant_components: int


class PkiAssessment(BaseModel):
    generated_on: date
    summary: dict[str, int]
    findings: list[Finding]
    components: list[ComponentAssessment]
    notes: list[str]
