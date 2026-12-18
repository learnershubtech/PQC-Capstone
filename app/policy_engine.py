"""Crypto-agility policy engine (project-defined profiles; not NIST controls).

Principles enforced:
  - explicit algorithm selection (nothing is inferred or defaulted)
  - no unauthorised downgrade (PQC -> classical)
  - production PQC disabled by default until independently approved (governed setting)
  - FAIL CLOSED: unknown profile, malformed request or any internal error => deny
Every decision is returned with reasons; callers must audit it.
"""
import json
from dataclasses import dataclass, field
from pathlib import Path

PROFILES_PATH = Path(__file__).resolve().parent.parent / "policies" / "crypto-profiles.json"
PRODUCTION_PQC_KEY = "production_pqc_enabled"

_PQC_PREFIXES = ("ML-KEM", "ML-DSA", "SLH-DSA")


def is_pqc(algorithm: str) -> bool:
    return algorithm.upper().startswith(_PQC_PREFIXES)


def load_profiles(path: Path = PROFILES_PATH) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))["profiles"]


def matches(value: str, patterns: list[str]) -> bool:
    """Exact match, or prefix match for patterns ending in '*'."""
    return any(value == p or (p.endswith("*") and value.startswith(p[:-1])) for p in patterns)


@dataclass
class Decision:
    allowed: bool
    profile: str
    reasons: list[str] = field(default_factory=list)
    required_evidence: list[str] = field(default_factory=list)


def evaluate(
    *,
    profile_id: str,
    environment: str,
    key_establishment: str | None,
    signature_algorithm: str | None,
    current_key_establishment: str | None = None,
    current_signature_algorithm: str | None = None,
    production_pqc_enabled: bool = False,
    profiles: dict | None = None,
) -> Decision:
    try:
        profiles = profiles if profiles is not None else load_profiles()
        profile = profiles.get(profile_id)
        if profile is None:
            return Decision(False, profile_id, [f"unknown profile '{profile_id}' (fail closed)"])

        reasons: list[str] = []
        if not key_establishment or not signature_algorithm:
            reasons.append("algorithms must be selected explicitly (key_establishment and signature_algorithm)")
        else:
            if not matches(key_establishment, profile["key_establishment"]):
                reasons.append(f"key establishment '{key_establishment}' is not permitted by profile {profile_id}")
            if not matches(signature_algorithm, profile["signature"]):
                reasons.append(f"signature algorithm '{signature_algorithm}' is not permitted by profile {profile_id}")

        if environment not in profile["environments"]:
            reasons.append(f"environment '{environment}' is not permitted by profile {profile_id}")

        requested_pqc = any(is_pqc(a) for a in (key_establishment, signature_algorithm) if a)
        if environment == "Production" and (profile["pqc"] or requested_pqc) and not production_pqc_enabled:
            reasons.append("production PQC is disabled until independently approved and validated")

        for current, requested, label in (
            (current_key_establishment, key_establishment, "key establishment"),
            (current_signature_algorithm, signature_algorithm, "signature"),
        ):
            if current and requested and is_pqc(current) and not is_pqc(requested):
                reasons.append(f"unauthorised downgrade of {label}: {current} -> {requested}")

        return Decision(not reasons, profile_id, reasons or ["all policy checks passed"],
                        profile.get("required_evidence", []))
    except Exception as exc:  # noqa: BLE001 - fail closed on ANY error
        return Decision(False, profile_id, [f"policy evaluation error, denied (fail closed): {type(exc).__name__}"])
