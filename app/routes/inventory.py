"""Inventory API routes."""
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from app import inventory_service as svc
from app.auth import ANALYST, VIEWER, Principal, require_role
from app.database import get_db
from app.schemas import AssetCreate, AssetRead, ImportResult

router = APIRouter(prefix="/assets", tags=["inventory"])


@router.post("", response_model=AssetRead, status_code=status.HTTP_201_CREATED)
def register_asset(
    payload: AssetCreate, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))
):
    try:
        return svc.create_asset(db, payload, who.username)
    except svc.DuplicateAssetError:
        raise HTTPException(status.HTTP_409_CONFLICT, "asset_id already exists") from None


@router.get("", response_model=list[AssetRead])
def list_assets(
    environment: str | None = None,
    owner: str | None = None,
    business_unit: str | None = None,
    protocol: str | None = None,
    key_establishment: str | None = None,
    signature_algorithm: str | None = None,
    q: str | None = Query(None, max_length=100, description="Search asset_id / application"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_role(VIEWER)),
):
    return svc.list_assets(
        db, environment=environment, owner=owner, business_unit=business_unit, protocol=protocol,
        key_establishment=key_establishment, signature_algorithm=signature_algorithm,
        q=q, limit=limit, offset=offset,
    )


@router.post("/import", response_model=ImportResult)
async def import_assets(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    who: Principal = Depends(require_role(ANALYST)),
):
    # Read at most limit+1 bytes so an oversized upload is never fully buffered.
    raw = await file.read(svc.MAX_CSV_BYTES + 1)
    try:
        return svc.import_csv(db, raw, who.username)
    except svc.CsvFormatError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None


@router.get("/{asset_id}", response_model=AssetRead)
def asset_detail(asset_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    asset = svc.get_asset(db, asset_id)
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "asset not found")
    return asset
