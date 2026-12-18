"""Risk assessment API routes."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app import assessment_service as svc
from app import inventory_service as inventory
from app.auth import ANALYST, VIEWER, Principal, require_role
from app.database import get_db
from app.schemas import AssessmentRead, RankedAsset, RiskSummary

router = APIRouter(prefix="/risk", tags=["risk"])


def _asset_or_404(db: Session, asset_id: str):
    asset = inventory.get_asset(db, asset_id)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    return asset


@router.post("/assess", status_code=status.HTTP_201_CREATED)
def assess_everything(db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    return {"assessed": svc.assess_all(db, who.username)}


@router.post("/assets/{asset_id}/assess", response_model=AssessmentRead, status_code=status.HTTP_201_CREATED)
def assess_one(asset_id: str, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    asset = _asset_or_404(db, asset_id)
    return svc.to_read(svc.assess_asset(db, asset, who.username), asset.asset_id)


@router.get("/assets/{asset_id}/history", response_model=list[AssessmentRead])
def assessment_history(asset_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return svc.history(db, _asset_or_404(db, asset_id))


@router.get("/assets/{asset_id}", response_model=AssessmentRead)
def latest_assessment(asset_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    rows = svc.history(db, _asset_or_404(db, asset_id))
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset has not been assessed yet")
    return rows[0]


@router.get("/ranking", response_model=list[RankedAsset])
def priority_ranking(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return svc.ranking(db)


@router.get("/summary", response_model=RiskSummary)
def dashboard_metrics(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return svc.summary(db)
