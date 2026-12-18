"""Transparent, configurable cryptographic risk scoring.

IMPORTANT: the weights, thresholds and next-action rules below are PROJECT-DEFINED
prioritisation assumptions. They are not NIST-prescribed and must be reviewed and
approved by the enterprise before use for real decisions.

Pure functions only (no database, no I/O) so every score is reproducible and unit-testable.
Decimal arithmetic avoids float edge cases at category boundaries (e.g. 79.999999).
"""
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

FACTORS = ("data_lifetime", "sensitivity", "exposure", "crypto_criticality")

DEFAULT_WEIGHTS: dict[str, Decimal] = {
    "data_lifetime": Decimal("0.35"),
    "sensitivity": Decimal("0.30"),
    "exposure": Decimal("0.20"),
    "crypto_criticality": Decimal("0.15"),
}

# (minimum score, label) evaluated top-down
DEFAULT_THRESHOLDS: tuple[tuple[Decimal, str], ...] = (
    (Decimal("80"), "Critical"),
    (Decimal("60"), "High"),
    (Decimal("40"), "Medium"),
    (Decimal("0"), "Low"),
)

FACTOR_LABELS = {
    "data_lifetime": "Data lifetime",
    "sensitivity": "Data sensitivity",
    "exposure": "Exposure",
    "crypto_criticality": "Cryptographic criticality",
}


class RiskConfigError(ValueError):
    pass


@dataclass(frozen=True)
class RiskResult:
    score: Decimal
    category: str
    contributions: dict[str, Decimal]  # weighted points per factor
    explanation: str
    migration_complexity: int
    complexity_band: str
    recommended_action: str


def validate_weights(weights: dict[str, Decimal]) -> None:
    if set(weights) != set(FACTORS):
        raise RiskConfigError(f"weights must define exactly {FACTORS}")
    if any(w < 0 for w in weights.values()):
        raise RiskConfigError("weights must be non-negative")
    if sum(weights.values()) != Decimal("1"):
        raise RiskConfigError("weights must sum to 1")


def classify(score: Decimal, thresholds=DEFAULT_THRESHOLDS) -> str:
    for minimum, label in thresholds:
        if score >= minimum:
            return label
    return thresholds[-1][1]


def complexity_band(complexity: int) -> str:
    """Migration complexity is reported SEPARATELY from risk (never part of the score)."""
    if complexity >= 70:
        return "High"
    if complexity >= 40:
        return "Medium"
    return "Low"


def recommended_action(category: str, band: str) -> str:
    """Project-defined next-action guidance; a human must approve material decisions."""
    if category in ("Critical", "High"):
        if band == "High":
            return (
                "Start migration planning now: dependency mapping, vendor/HSM/PKI support checks, "
                "and a PQC pilot in a test environment. Collect configuration evidence."
            )
        return (
            "Prioritise for PQC pilot validation in a test environment and gather configuration "
            "and interoperability evidence."
        )
    if category == "Medium":
        return "Schedule assessment: confirm data retention and dependencies, then plan in the next cycle."
    return "Monitor: keep inventory current and revisit at the next scheduled assessment."


def assess(
    *,
    data_lifetime: int,
    sensitivity: int,
    exposure: int,
    crypto_criticality: int,
    migration_complexity: int,
    weights: dict[str, Decimal] | None = None,
    thresholds=DEFAULT_THRESHOLDS,
) -> RiskResult:
    weights = weights or DEFAULT_WEIGHTS
    validate_weights(weights)
    values = {
        "data_lifetime": data_lifetime,
        "sensitivity": sensitivity,
        "exposure": exposure,
        "crypto_criticality": crypto_criticality,
    }
    for name, v in {**values, "migration_complexity": migration_complexity}.items():
        if not 0 <= v <= 100:
            raise RiskConfigError(f"{name} must be between 0 and 100")

    contributions = {k: Decimal(values[k]) * weights[k] for k in FACTORS}
    score = sum(contributions.values()).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    category = classify(score, thresholds)
    band = complexity_band(migration_complexity)

    top = max(FACTORS, key=lambda k: contributions[k])
    parts = ", ".join(
        f"{FACTOR_LABELS[k]} {values[k]} x {weights[k]} = {contributions[k].quantize(Decimal('0.01'))}"
        for k in FACTORS
    )
    explanation = (
        f"Score {score} ({category}) = {parts}. Largest contributor: {FACTOR_LABELS[top]}. "
        f"Migration complexity {migration_complexity} ({band}) is reported separately and does not "
        "affect the score. Weights and thresholds are project-defined assumptions, not NIST requirements."
    )
    return RiskResult(
        score=score,
        category=category,
        contributions={k: v.quantize(Decimal("0.01")) for k, v in contributions.items()},
        explanation=explanation,
        migration_complexity=migration_complexity,
        complexity_band=band,
        recommended_action=recommended_action(category, band),
    )
