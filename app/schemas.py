"""Pydantic schemas: the validation boundary for all inventory input."""
from datetime import date, datetime
from enum import Enum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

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
