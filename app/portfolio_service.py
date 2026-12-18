"""Executive portfolio views: dashboard and migration roadmap.

Everything here is DERIVED from data already in the platform (inventory, risk, PKI, evidence, policy,
audit, AI recommendations). Nothing is invented, and nothing is called "ready" or "quantum-safe".
Thresholds below are project-defined prioritisation aids, not NIST or regulatory requirements.
"""
from collections import Counter
from datetime import date

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import (
    ai_context,
    assessment_service,
    audit_service,
    checkpoint_service,
    dependency_service,
    encryption,
    pki_service,
    policy_engine,
)
from app.models import AiRecommendation, Asset, AuditEvent, Certificate, Evidence, KnowledgeDocument, PolicySetting

# Project-defined HNDL screening thresholds (NOT NIST values).
HNDL_LIFETIME_THRESHOLD = 70
HNDL_SENSITIVITY_THRESHOLD = 70
CERT_EXPIRY_WARNING_DAYS = 90

DATA_LABEL = "Synthetic/representative data - not real bank systems or evidence."

WAVES = (
    "Wave 0 - Establish evidence",
    "Wave 1 - Pilot in non-production",
    "Wave 2 - Pre-production validation",
    "Wave 3 - Production change (separately approved)",
)

WAVE_EXIT_CRITERIA = {
    WAVES[0]: [
        "Evidence reference attached for each asset's recorded configuration",
        "Certificate dependencies linked; issuing-CA readiness evidence recorded per dimension",
        "Risk assessment run and owner-supplied scores reviewed",
    ],
    WAVES[1]: [
        "Pilot profile allowed by the policy engine for the target environment",
        "Interoperability evidence for clients and servers in the pilot",
        "Performance measured on representative hardware (library benchmarks are indicative only)",
    ],
    WAVES[2]: [
        "Rollback plan and classical fallback validated",
        "HSM/KMS, monitoring, and certificate-validation library support evidenced",
        "Architecture decision approved by a person other than the requester",
    ],
    WAVES[3]: [
        "Production PQC setting enabled by an admin with a recorded approval reference",
        "Independent approval of the change; audit chain verified against an external checkpoint",
        "Operational runbooks and incident procedures updated",
    ],
}


def _count(db: Session, stmt) -> int:
    return db.scalar(stmt) or 0


def hndl_candidates(assets: list[Asset]) -> list[Asset]:
    """Harvest-now-decrypt-later screen: quantum-vulnerable key establishment AND long-lived, sensitive data."""
    return [a for a in assets
            if pki_service.quantum_vulnerable(a.key_establishment)
            and a.data_lifetime >= HNDL_LIFETIME_THRESHOLD and a.sensitivity >= HNDL_SENSITIVITY_THRESHOLD]


def _dependency_summary(db: Session) -> dict:
    g = dependency_service.graph(db)
    return {"recorded_edges": len(g["edges"]), "circular_dependencies": g["circular_dependencies"],
            "most_depended_on": g["most_depended_on"],
            "note": "Only recorded edges count; an empty graph means 'not recorded', not 'no dependencies'."}


def _checkpoint_status(db: Session) -> dict:
    saved = checkpoint_service.stored(db)
    info = {"signing_configured": checkpoint_service.signing_configured(), "stored_checkpoints": len(saved),
            "latest_checkpoint_head_seq": None, "latest_verified": None, "events_since_latest": None}
    if saved:
        latest = saved[-1]
        result = checkpoint_service.verify(db, latest)
        info.update(latest_checkpoint_head_seq=latest["payload"]["head_seq"], latest_verified=result["valid"],
                    events_since_latest=result.get("events_since_checkpoint"))
        if not result["valid"]:
            info["problem"] = result["reason"]
    info["note"] = ("Checkpoints held in the database are convenience copies; an attacker with database write access can "
                    "delete them. Verify an externally stored checkpoint for assurance.")
    return info


def dashboard(db: Session, today: date | None = None) -> dict:
    today = today or date.today()
    assets = list(db.scalars(select(Asset).order_by(Asset.asset_id)))
    risk = assessment_service.summary(db, top_n=5)
    evidence_asset_pks = set(db.scalars(select(Evidence.asset_pk).distinct()))
    pki = pki_service.assess(db, today)

    certs = list(db.scalars(select(Certificate)))
    expiring = sorted(
        ({"serial": c.serial, "subject": c.subject, "not_after": c.not_after.isoformat(),
          "days_left": (c.not_after - today).days}
         for c in certs if c.status == "Active" and (c.not_after - today).days <= CERT_EXPIRY_WARNING_DAYS),
        key=lambda x: x["days_left"])
    readiness = Counter(comp.pqc_overall for comp in pki.components)

    setting = db.get(PolicySetting, policy_engine.PRODUCTION_PQC_KEY)
    chain = audit_service.verify_chain(db)
    rec_status = Counter(db.scalars(select(AiRecommendation.status)))
    doc_status = Counter(db.scalars(select(KnowledgeDocument.status)))
    hndl = hndl_candidates(assets)

    caveats = [
        DATA_LABEL,
        "Scores and thresholds are project-defined prioritisation aids, not NIST or regulatory requirements.",
        "Inventory values are owner-supplied and not independently verified by this platform.",
        "Counts of 'quantum-vulnerable' reflect algorithm names in the inventory; they do not prove or disprove "
        "real-world exposure, and absence of a flag does not mean an asset is quantum-safe.",
    ]
    if not risk.assessed_assets:
        caveats.append("No risk assessments have been run yet.")
    if not checkpoint_service.signing_configured():
        caveats.append("Signed audit checkpoints are NOT configured; the audit log is tamper-evident only against partial edits.")
    if not encryption.keyring():
        caveats.append("Field-level encryption at rest is NOT enabled (no key configured); sensitive text is stored in plaintext.")
    return {
        "generated_on": today.isoformat(),
        "data_label": DATA_LABEL,
        "inventory": {
            "total_assets": len(assets),
            "by_environment": dict(Counter(a.environment for a in assets)),
            "quantum_vulnerable_key_establishment": sum(pki_service.quantum_vulnerable(a.key_establishment) for a in assets),
            "quantum_vulnerable_signature": sum(pki_service.quantum_vulnerable(a.signature_algorithm) for a in assets),
            "assets_with_evidence": sum(a.id in evidence_asset_pks for a in assets),
            "assets_without_evidence": [a.asset_id for a in assets if a.id not in evidence_asset_pks],
        },
        "risk": {
            "assessed_assets": risk.assessed_assets, "average_score": risk.average_score,
            "by_category": risk.by_category,
            "top_risks": [{"rank": r.rank, "asset_id": r.asset_id, "application": r.application, "score": r.score,
                           "category": r.category, "complexity_band": r.complexity_band} for r in risk.highest_risk],
        },
        "dependencies": _dependency_summary(db),
        "harvest_now_decrypt_later": {
            "screen": f"quantum-vulnerable key establishment AND data_lifetime >= {HNDL_LIFETIME_THRESHOLD} "
                      f"AND sensitivity >= {HNDL_SENSITIVITY_THRESHOLD} (project-defined screen)",
            "flagged_assets": [a.asset_id for a in hndl],
        },
        "pki": {
            "components": len(pki.components), "certificates": len(certs),
            "findings_by_severity": pki.summary,
            "pqc_readiness_overall": dict(readiness),
            "certificates_expiring_within_days": CERT_EXPIRY_WARNING_DAYS, "expiring_certificates": expiring,
        },
        "governance": {
            "production_pqc_enabled": setting is not None and setting.value == "true",
            "audit_events": _count(db, select(func.count()).select_from(AuditEvent)),
            "audit_chain_valid": bool(chain.valid),
            "audit_note": "Internal verification only; compare against an external checkpoint to detect truncation.",
            "encryption_at_rest": encryption.status(),
            "audit_checkpoint": _checkpoint_status(db),
            "ai_recommendations": dict(rec_status),
            "knowledge_documents": dict(doc_status),
        },
        "headline": (
            "No asset is represented as quantum-safe or migration-ready by this platform. "
            f"{len(hndl)} asset(s) meet the project's harvest-now-decrypt-later screen."
        ),
        "caveats": caveats,
    }


def roadmap(db: Session) -> dict:
    """Evidence-gated waves. Sequencing only - no dates or durations are estimated."""
    ranked = {r.asset_id: r for r in assessment_service.ranking(db)}
    dependents = dependency_service.dependent_count(db)
    entries = []
    for asset in db.scalars(select(Asset).order_by(Asset.asset_id)):
        ctx = ai_context.build(db, asset)
        blockers = [m for m in ctx.missing_evidence if m.blocking]
        vulnerable = pki_service.quantum_vulnerable(asset.key_establishment) or pki_service.quantum_vulnerable(asset.signature_algorithm)
        rank = ranked.get(asset.asset_id)
        if blockers:
            wave, reason = WAVES[0], "Blocking evidence is missing: " + "; ".join(m.description for m in blockers)
        elif not vulnerable:
            wave, reason = WAVES[0], "No quantum-vulnerable public-key algorithm recorded; confirm the inventory entry."
        elif asset.environment in ("Test", "Development"):
            wave, reason = WAVES[1], "Non-production asset with recorded evidence: candidate for a controlled pilot."
        elif asset.environment == "Pre-Production":
            wave, reason = WAVES[2], "Pre-production asset: validate after a successful pilot."
        else:
            wave, reason = WAVES[2], "Production asset: validate in pre-production first; production change is Wave 3."
        entries.append({
            "asset_id": asset.asset_id, "application": asset.application, "environment": asset.environment,
            "wave": wave, "reason": reason,
            "risk_score": rank.score if rank else None, "risk_category": rank.category if rank else None,
            "migration_complexity": asset.migration_complexity,
            "transitive_dependents": dependents.get(asset.asset_id, 0),
            "blocking_evidence": [m.id for m in blockers],
        })
    entries.sort(key=lambda e: (WAVES.index(e["wave"]), -(e["risk_score"] or -1), e["migration_complexity"], e["asset_id"]))
    return {
        "data_label": DATA_LABEL,
        "method": "Wave 0 until blocking evidence exists; then pilot (Test/Development), pre-production validation, "
                  "and only afterwards a separately approved production change. Within a wave: higher risk score first, "
                  "then lower migration complexity. Project-defined sequencing, not a NIST or regulatory timeline.",
        "waves": [{"wave": w, "exit_criteria": WAVE_EXIT_CRITERIA[w],
                   "assets": [e for e in entries if e["wave"] == w]} for w in WAVES],
        "portfolio_actions": [
            "Record issuing-CA PQC readiness evidence for every CA in a certificate chain used by an in-scope asset.",
            "Keep classical algorithms in place and monitored until a pilot is validated and approved.",
            "Decide the hybrid versus PQC-only position per protocol with the relevant standards and vendor support in view.",
        ],
        "not_estimated": "Durations, costs and staffing are not estimated; they depend on vendor and organisational factors not in the data.",
    }
