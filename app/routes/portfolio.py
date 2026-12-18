"""Executive portfolio views (read-only)."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app import portfolio_service
from app.auth import VIEWER, Principal, require_role
from app.database import get_db

router = APIRouter(prefix="/portfolio", tags=["portfolio"])


@router.get("/dashboard")
def dashboard(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    """Executive summary derived from platform data. Never states an asset is quantum-safe or ready."""
    return portfolio_service.dashboard(db)


@router.get("/roadmap")
def roadmap(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    """Evidence-gated migration waves (sequencing only; no dates or costs are estimated)."""
    return portfolio_service.roadmap(db)
