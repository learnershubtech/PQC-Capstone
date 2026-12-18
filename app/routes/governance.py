"""Audit, policy and evidence routes."""
from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit_service as audit
from app import checkpoint_service as checkpoints
from app import inventory_service as inventory
from app import policy_engine
from app.auth import ADMIN, ANALYST, VIEWER, Principal, require_role
from app.database import get_db
from app.models import Evidence, PolicySetting
from app.schemas import (
    AuditEventRead,
    AuditVerification,
    EvidenceCreate,
    EvidenceRead,
    PolicyDecision,
    PolicyEvaluationRequest,
    ProductionPqcChange,
)

audit_router = APIRouter(prefix="/audit", tags=["audit"])
policy_router = APIRouter(prefix="/policy", tags=["policy"])
evidence_router = APIRouter(prefix="/assets", tags=["evidence"])


# ---- audit (admin only: the log can contain operational detail) ----
@audit_router.get("/events", response_model=list[AuditEventRead])
def audit_events(
    action: str | None = Query(None, max_length=64),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(ADMIN)),
):
    return audit.list_events(db, limit=limit, offset=offset, action=action)


@audit_router.get("/head")
def audit_head(db: Session = Depends(get_db), _: Principal = Depends(require_role(ADMIN))):
    """Export this externally (WORM storage / ticket / signed checkpoint) to detect full rewrites."""
    result = audit.verify_chain(db)
    return {"head_seq": result.head_seq, "head_hash": result.head_hash}


@audit_router.get("/verify", response_model=AuditVerification)
def audit_verify(
    expected_head_seq: int | None = Query(None, ge=0),
    expected_head_hash: str | None = Query(None, pattern=r"^[a-f0-9]{64}$"),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(ADMIN)),
):
    return AuditVerification(**audit.verify_chain(
        db, expected_head_seq=expected_head_seq, expected_head_hash=expected_head_hash
    ).__dict__)


# ---- signed checkpoints ----
def _checkpoint_guard(call):
    try:
        return call()
    except checkpoints.NotConfigured as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    except checkpoints.CheckpointError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None


@audit_router.post("/checkpoints", status_code=status.HTTP_201_CREATED)
def create_checkpoint(db: Session = Depends(get_db), who: Principal = Depends(require_role(ADMIN))):
    """Sign the current audit head (ML-DSA-65). EXPORT the result to storage the application cannot write."""
    return _checkpoint_guard(lambda: checkpoints.create(db, who.username))


@audit_router.get("/checkpoints")
def list_checkpoints(db: Session = Depends(get_db), _: Principal = Depends(require_role(ADMIN))):
    """Checkpoints stored in the database (convenience copies; trust only externally held ones)."""
    return checkpoints.stored(db)


@audit_router.get("/signing-key")
def signing_key(_: Principal = Depends(require_role(ADMIN))):
    """Public verification key and id. Store it outside the application."""
    return _checkpoint_guard(checkpoints.public_key_info)


@audit_router.post("/checkpoints/verify")
def verify_checkpoint(document: dict | None = Body(None), db: Session = Depends(get_db),
                      _: Principal = Depends(require_role(ADMIN))):
    """Verify a checkpoint document you hold externally; with no body, verify the latest stored one."""
    if document is None:
        saved = checkpoints.stored(db)
        if not saved:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no checkpoints exist")
        document = saved[-1]
    return _checkpoint_guard(lambda: checkpoints.verify(db, document))


# ---- policy ----
def production_pqc_enabled(db: Session) -> bool:
    row = db.get(PolicySetting, policy_engine.PRODUCTION_PQC_KEY)
    return row is not None and row.value == "true"  # absent or anything else => disabled (default deny)


@policy_router.get("/profiles")
def list_profiles(_: Principal = Depends(require_role(VIEWER)), db: Session = Depends(get_db)):
    return {"profiles": policy_engine.load_profiles(), "production_pqc_enabled": production_pqc_enabled(db)}


@policy_router.post("/evaluate", response_model=PolicyDecision)
def evaluate_policy(
    req: PolicyEvaluationRequest, db: Session = Depends(get_db),
    who: Principal = Depends(require_role(ANALYST)),
):
    decision = policy_engine.evaluate(
        profile_id=req.profile, environment=req.environment.value,
        key_establishment=req.key_establishment, signature_algorithm=req.signature_algorithm,
        current_key_establishment=req.current_key_establishment,
        current_signature_algorithm=req.current_signature_algorithm,
        production_pqc_enabled=production_pqc_enabled(db),
    )
    ev = audit.record(
        db, actor=who.username, action="policy.decision", entity_type="asset",
        entity_id=req.asset_id or "n/a",
        details={"profile": req.profile, "environment": req.environment.value,
                 "key_establishment": req.key_establishment, "signature_algorithm": req.signature_algorithm,
                 "current_key_establishment": req.current_key_establishment,
                 "current_signature_algorithm": req.current_signature_algorithm,
                 "allowed": decision.allowed, "reasons": decision.reasons},
    )
    db.commit()
    return PolicyDecision(allowed=decision.allowed, profile=decision.profile, reasons=decision.reasons,
                          required_evidence=decision.required_evidence, audit_seq=ev.seq)


@policy_router.put("/production-pqc")
def set_production_pqc(
    change: ProductionPqcChange, db: Session = Depends(get_db),
    who: Principal = Depends(require_role(ADMIN)),
):
    """Enabling production PQC needs an approval reference (independent approval is a HUMAN process;
    this field records where that approval lives - it is not verified by the prototype)."""
    previous = production_pqc_enabled(db)
    row = db.get(PolicySetting, policy_engine.PRODUCTION_PQC_KEY)
    if row is None:
        row = PolicySetting(key=policy_engine.PRODUCTION_PQC_KEY, value="false", changed_by=who.username)
        db.add(row)
    row.value = "true" if change.enabled else "false"
    row.changed_by, row.approval_reference = who.username, change.approval_reference
    audit.record(db, actor=who.username, action="policy.production_pqc_changed", entity_type="policy",
                 entity_id=policy_engine.PRODUCTION_PQC_KEY,
                 details={"from": previous, "to": change.enabled, "approval_reference": change.approval_reference})
    db.commit()
    return {"production_pqc_enabled": change.enabled}


# ---- evidence references ----
@evidence_router.post("/{asset_id}/evidence", response_model=EvidenceRead, status_code=status.HTTP_201_CREATED)
def add_evidence(
    asset_id: str, payload: EvidenceCreate, db: Session = Depends(get_db),
    who: Principal = Depends(require_role(ANALYST)),
):
    asset = inventory.get_asset(db, asset_id)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    item = Evidence(asset_pk=asset.id, reference=payload.reference, description=payload.description,
                    content_sha256=payload.content_sha256, submitted_by=who.username)
    db.add(item)
    audit.record(db, actor=who.username, action="evidence.added", entity_type="asset", entity_id=asset_id,
                 details={"reference": payload.reference, "content_sha256": payload.content_sha256})
    db.commit()
    db.refresh(item)
    return item


@evidence_router.get("/{asset_id}/evidence", response_model=list[EvidenceRead])
def list_evidence(asset_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    asset = inventory.get_asset(db, asset_id)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    return list(db.scalars(select(Evidence).where(Evidence.asset_pk == asset.id).order_by(Evidence.id)))
