"""PKI API routes."""
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import pki_service as svc
from app.auth import ANALYST, VIEWER, Principal, require_role
from app.database import get_db
from app.models import Certificate, CertificateProfile, PkiComponent, TrustRelationship
from app.schemas import (
    CertificateCreate,
    CertificateRead,
    PkiAssessment,
    PkiComponentCreate,
    PkiComponentRead,
    ProfileCreate,
    ProfileRead,
    ReadinessCreate,
    TrustCreate,
    TrustRead,
)

router = APIRouter(prefix="/pki", tags=["pki"])


def _guard(call):
    try:
        return call()
    except svc.NotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except svc.PkiError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None


@router.post("/components", response_model=PkiComponentRead, status_code=201)
def create_component(body: PkiComponentCreate, db: Session = Depends(get_db),
                     who: Principal = Depends(require_role(ANALYST))):
    return svc.component_read(db, _guard(lambda: svc.create_component(db, body, who.username)))


@router.get("/components", response_model=list[PkiComponentRead])
def list_components(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return [svc.component_read(db, c) for c in db.scalars(select(PkiComponent).order_by(PkiComponent.component_id))]


@router.get("/components/{component_id}/chain")
def component_chain(component_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    comp = _guard(lambda: svc.get_component(db, component_id))
    return {"component_id": component_id, "chain_to_root": _guard(lambda: svc.chain(db, comp))}


@router.post("/components/{component_id}/trust", response_model=TrustRead, status_code=201)
def add_trust(component_id: str, body: TrustCreate, db: Session = Depends(get_db),
              who: Principal = Depends(require_role(ANALYST))):
    return _guard(lambda: svc.add_trust(db, component_id, body, who.username))


@router.get("/components/{component_id}/trust", response_model=list[TrustRead])
def list_trust(component_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    comp = _guard(lambda: svc.get_component(db, component_id))
    return list(db.scalars(select(TrustRelationship).where(TrustRelationship.component_pk == comp.id)))


@router.post("/components/{component_id}/pqc-readiness", status_code=201)
def record_readiness(component_id: str, body: ReadinessCreate, db: Session = Depends(get_db),
                     who: Principal = Depends(require_role(ANALYST))):
    row = _guard(lambda: svc.record_readiness(db, component_id, body, who.username))
    return {"id": row.id, "dimension": row.dimension, "status": row.status}


@router.post("/profiles", response_model=ProfileRead, status_code=201)
def create_profile(body: ProfileCreate, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    return svc.profile_read(db, _guard(lambda: svc.create_profile(db, body, who.username)))


@router.get("/profiles", response_model=list[ProfileRead])
def list_profiles(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return [svc.profile_read(db, p) for p in db.scalars(select(CertificateProfile).order_by(CertificateProfile.profile_id))]


@router.post("/certificates", response_model=CertificateRead, status_code=201)
def register_certificate(body: CertificateCreate, db: Session = Depends(get_db),
                         who: Principal = Depends(require_role(ANALYST))):
    return svc.certificate_read(db, _guard(lambda: svc.create_certificate(db, body, who.username)))


@router.get("/certificates", response_model=list[CertificateRead])
def list_certificates(
    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
    db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER)),
):
    rows = db.scalars(select(Certificate).order_by(Certificate.id).limit(limit).offset(offset))
    return [svc.certificate_read(db, c) for c in rows]


@router.get("/assessment", response_model=PkiAssessment)
def pki_assessment(db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return svc.assess(db)
