"""Builds the FACT BASE for an AI-assisted assessment from the database.

Everything an AI provider may state as fact comes from here, tagged with an id (F1, F2, ...) and a
source. Missing evidence is computed deterministically (never guessed by a model). Providers are
only allowed to REFER to these ids; they cannot add facts, dependencies or identifiers.
"""
import hashlib
import json
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import dependency_service, pki_service, policy_engine
from app import pqc_registry as reg
from app.models import Asset, Certificate, Evidence, PkiComponent, PolicySetting, RiskAssessment

PHASES = (
    "Phase 0 - Discover and evidence",
    "Phase 1 - Pilot in test environment",
    "Phase 2 - Pre-production validation",
    "Phase 3 - Production rollout (needs independent approval)",
)

STANDING_ASSUMPTIONS = {
    "A1": "Risk scores use project-defined weights and thresholds, not NIST-prescribed values.",
    "A2": "Data lifetime, sensitivity, exposure and criticality values are owner-supplied and have not been independently verified.",
    "A3": "Cryptographic configuration is as recorded in the inventory; it was not observed by this platform.",
    "A4": "An algorithm name in the inventory is not evidence that the asset is quantum-safe; configuration and interoperability evidence are required.",
}


@dataclass
class Fact:
    id: str
    statement: str
    source: str


@dataclass
class MissingItem:
    id: str
    description: str
    blocking: bool = False


@dataclass
class AssessmentContext:
    asset_id: str
    environment: str
    facts: list[Fact] = field(default_factory=list)
    assumptions: dict[str, str] = field(default_factory=dict)
    missing_evidence: list[MissingItem] = field(default_factory=list)
    catalogue: list[dict] = field(default_factory=list)
    known_identifiers: set[str] = field(default_factory=set)
    max_phase_index: int = 0
    baseline_phase_index: int = 0
    required_approvals: list[str] = field(default_factory=list)
    retrieval_query: str = ""

    def fact_ids(self) -> set[str]:
        return {f.id for f in self.facts}

    def as_dict(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "facts": [f.__dict__ for f in self.facts],
            "assumptions": self.assumptions,
            "missing_evidence": [m.__dict__ for m in self.missing_evidence],
            "algorithm_catalogue": self.catalogue,
            "allowed_phases": list(PHASES[: self.max_phase_index + 1]),
            "baseline_phase": PHASES[self.baseline_phase_index],
            "required_human_approvals": self.required_approvals,
        }

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _production_pqc_enabled(db: Session) -> bool:
    row = db.get(PolicySetting, policy_engine.PRODUCTION_PQC_KEY)
    return row is not None and row.value == "true"


def build(db: Session, asset: Asset) -> AssessmentContext:
    ctx = AssessmentContext(asset_id=asset.asset_id, environment=asset.environment)
    n = 0

    def fact(statement: str, source: str) -> str:
        nonlocal n
        n += 1
        ctx.facts.append(Fact(f"F{n}", statement, source))
        return f"F{n}"

    ctx.known_identifiers.add(asset.asset_id)
    fact(f"Asset {asset.asset_id} ('{asset.application}') runs in {asset.environment}; owner: {asset.owner}"
         + (f"; business unit: {asset.business_unit}" if asset.business_unit else "") + ".", f"asset:{asset.asset_id}")
    fact(f"Recorded configuration: protocol {asset.protocol}; key establishment {asset.key_establishment}; "
         f"signature {asset.signature_algorithm}"
         + (f"; certificate type {asset.certificate_type}" if asset.certificate_type else "") + ".",
         f"asset:{asset.asset_id}")
    fact(f"Owner-supplied scores (0-100): data lifetime {asset.data_lifetime}, sensitivity {asset.sensitivity}, "
         f"exposure {asset.exposure}, cryptographic criticality {asset.crypto_criticality}, "
         f"migration complexity {asset.migration_complexity}.", f"asset:{asset.asset_id}")
    kex_vuln = pki_service.quantum_vulnerable(asset.key_establishment)
    sig_vuln = pki_service.quantum_vulnerable(asset.signature_algorithm)
    fact(f"Quantum-vulnerable public-key algorithms in use: key establishment {'yes' if kex_vuln else 'no'} "
         f"({asset.key_establishment}), signature {'yes' if sig_vuln else 'no'} ({asset.signature_algorithm}).",
         "rule:pki_service.quantum_vulnerable")

    latest = db.scalars(select(RiskAssessment).where(RiskAssessment.asset_pk == asset.id)
                        .order_by(RiskAssessment.id.desc()).limit(1)).first()
    if latest:
        fact(f"Latest risk assessment ({latest.model_version}): score {latest.score:.2f}, category {latest.category}, "
             f"migration complexity band {latest.complexity_band}.", f"risk_assessment:{asset.asset_id}")
    else:
        ctx.missing_evidence.append(MissingItem("ME-risk-assessment", "No risk assessment has been run for this asset.", True))

    evidence = list(db.scalars(select(Evidence).where(Evidence.asset_pk == asset.id).order_by(Evidence.id)))
    if evidence:
        fact(f"{len(evidence)} evidence reference(s) attached: " + "; ".join(e.reference for e in evidence[:5]) + ".",
             f"evidence:{asset.asset_id}")
    else:
        ctx.missing_evidence.append(MissingItem("ME-evidence", "No evidence references are attached to this asset.", True))
    if not asset.discovery_source:
        ctx.missing_evidence.append(MissingItem("ME-discovery-source", "Discovery source of the configuration is not recorded."))
    if not asset.assessment_date:
        ctx.missing_evidence.append(MissingItem("ME-assessment-date", "No assessment date is recorded."))
    graph = dependency_service.impact(db, asset.asset_id)
    direct = dependency_service.direct(db, asset.asset_id)
    if direct["depends_on"] or direct["depended_on_by"]:
        for item in (*graph["dependents"], *graph["dependencies"]):
            ctx.known_identifiers.add(item["asset_id"])
        parts = []
        if direct["depends_on"]:
            parts.append("depends on " + ", ".join(f"{d['asset_id']} ({d['kind']})" for d in direct["depends_on"]))
        if direct["depended_on_by"]:
            parts.append("is directly depended on by " + ", ".join(d["asset_id"] for d in direct["depended_on_by"]))
        parts.append(f"{len(graph['dependents'])} asset(s) transitively depend on it")
        if graph["third_party_dependencies"]:
            parts.append("relies on third-party endpoint(s) " + ", ".join(graph["third_party_dependencies"])
                         + " whose algorithm support is outside this platform's control")
        fact(f"Recorded dependency graph: {asset.asset_id} " + "; ".join(parts) + ".", f"dependency-graph:{asset.asset_id}")
    elif not asset.dependencies:
        ctx.missing_evidence.append(MissingItem("ME-dependencies", "Application dependency information is not recorded."))

    certs = list(db.scalars(select(Certificate).where(Certificate.asset_pk == asset.id)))
    readiness_gaps = []
    for cert in certs:
        issuer = db.get(PkiComponent, cert.issuer_pk)
        chain_ids = pki_service.chain(db, issuer)
        ctx.known_identifiers.update(chain_ids)
        fact(f"Certificate {issuer.component_id}/{cert.serial} ({cert.key_algorithm}, signed {cert.signature_algorithm}) "
             f"expires {cert.not_after}; status {cert.status}; chain: {' -> '.join(chain_ids)}.",
             f"certificate:{issuer.component_id}/{cert.serial}")
        cells = pki_service._latest_readiness(db, issuer)
        overall = pki_service.pqc_overall(cells)
        fact(f"PQC readiness evidence for issuing CA {issuer.component_id}: {overall}.", f"pki_component:{issuer.component_id}")
        if not overall.startswith("Evidence recorded"):
            readiness_gaps.append(issuer.component_id)
            ctx.missing_evidence.append(MissingItem(
                f"ME-ca-readiness-{issuer.component_id}",
                f"PQC readiness of issuing CA {issuer.component_id} lacks validated evidence ({overall}).", True))
    if not certs and ("X.509" in (asset.certificate_type or "") or "TLS" in asset.protocol.upper()):
        ctx.missing_evidence.append(MissingItem(
            "ME-certificates", "No certificate dependencies are linked to this asset although it uses certificates/TLS.", True))
    ctx.missing_evidence.append(MissingItem(
        "ME-interoperability", "Client and server support for any target algorithm has not been evidenced for this asset."))

    prod_enabled = _production_pqc_enabled(db)
    ctx.catalogue = [
        {"name": a.name, "family": a.family, "standard": a.standard, "permitted_by_profiles": reg.profiles_allowing(a.name)}
        for a in reg.REGISTRY
    ]
    for a in reg.REGISTRY:
        ctx.known_identifiers.add(a.name)
    for label, kex, sig in (("B", "ML-KEM-768", "ML-DSA-65"), ("C", "ML-KEM-768", "SLH-DSA-SHA2-128s")):
        d = policy_engine.evaluate(profile_id=label, environment=asset.environment, key_establishment=kex,
                                   signature_algorithm=sig, production_pqc_enabled=prod_enabled)
        fact(f"Policy engine, profile {label} ({kex} + {sig}) for {asset.environment}: "
             f"{'allowed' if d.allowed else 'denied'}" + ("" if d.allowed else " - " + "; ".join(d.reasons)) + ".",
             f"policy-engine:profile-{label}")
    fact(f"Production PQC setting: {'enabled' if prod_enabled else 'disabled (default)'}.", "policy-setting:production_pqc_enabled")

    # Deterministic phase rules (project-defined): evidence first, then pilot, never skip ahead.
    blocking = [m for m in ctx.missing_evidence if m.blocking]
    risk_cat = latest.category if latest else None
    if blocking:
        ctx.baseline_phase_index = 0  # evidence first
    elif risk_cat in ("Critical", "High", "Medium"):
        ctx.baseline_phase_index = 1  # pilot in a test environment
    else:
        ctx.baseline_phase_index = 0
    ctx.max_phase_index = 2 if not blocking else 1
    if prod_enabled and not blocking and not readiness_gaps:
        ctx.max_phase_index = 3

    ctx.assumptions = dict(STANDING_ASSUMPTIONS)
    if not asset.discovery_source:
        ctx.assumptions["A5"] = "Configuration provenance is unknown because no discovery source is recorded."
    ctx.required_approvals = [
        "Human approval of this recommendation before any action",
        "Architecture decision on target algorithm and migration phase",
    ]
    if asset.environment == "Production":
        ctx.required_approvals.append("Independent approval and recorded approval reference before enabling production PQC")
    ctx.retrieval_query = (f"{asset.key_establishment} {asset.signature_algorithm} {asset.protocol} migration pilot "
                           f"ML-KEM ML-DSA hybrid certificate evidence")
    return ctx
