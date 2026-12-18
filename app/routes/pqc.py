"""PQC registry, provider evaluation, demonstrations, cross-checks and benchmarks."""
import threading
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.orm import Session

from app import audit_service as audit
from app import pqc_bench, pqc_demos, pqc_matrix
from app import pqc_providers as prov
from app import pqc_registry as reg
from app.auth import ANALYST, VIEWER, Principal, require_role
from app.database import get_db

router = APIRouter(prefix="/pqc", tags=["pqc"])

# Demonstrations spawn processes / burn CPU: allow one at a time (cheap protection until rate limiting exists).
_busy = threading.Lock()


class Algo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithm: str

    @field_validator("algorithm")
    @classmethod
    def known(cls, v: str) -> str:
        if v not in reg.BY_NAME:
            raise ValueError("unknown algorithm; see GET /pqc/registry")
        return v


class DemoRequest(Algo):
    provider: Literal["cryptography", "openssl-cli"] | None = None


class TlsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kex_group: Literal["X25519", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
    certificate_algorithm: Literal["EC-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


class BenchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    algorithms: list[str] = Field(min_length=1, max_length=6)
    iterations: int = Field(10, ge=1, le=pqc_bench.MAX_ITERATIONS_LIBRARY)
    include_classical: bool = False

    @field_validator("algorithms")
    @classmethod
    def known(cls, v: list[str]) -> list[str]:
        bad = [a for a in v if a not in reg.BY_NAME]
        if bad:
            raise ValueError(f"unknown algorithms: {bad}")
        return v


def _exclusive(call):
    if not _busy.acquire(blocking=False):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "another PQC run is in progress; retry shortly")
    try:
        return call()
    except pqc_demos.DemoUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from None
    finally:
        _busy.release()


@router.get("/registry")
def registry(family: Literal["KEM", "Signature"] | None = None,
             algorithm: Literal["ML-KEM", "ML-DSA", "SLH-DSA"] | None = None,
             _: Principal = Depends(require_role(VIEWER))):
    items = [a for a in reg.REGISTRY if (not family or a.family == family) and (not algorithm or a.algorithm == algorithm)]
    return {
        "note": "Reference data from FIPS 203/204/205. Presence here is not an approval; see policy profiles.",
        "algorithms": [
            {**a.__dict__, "verified_providers": prov.providers_for(a.name), "permitted_by_profiles": reg.profiles_allowing(a.name)}
            for a in items
        ],
    }


@router.get("/providers")
def providers(_: Principal = Depends(require_role(VIEWER))):
    return {"providers": prov.provider_report()}


@router.get("/interoperability")
def interoperability(_: Principal = Depends(require_role(VIEWER))):
    return pqc_matrix.build()


@router.post("/demo")
def demo(req: DemoRequest, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    result = _exclusive(lambda: pqc_demos.run_demo(req.algorithm, req.provider)).as_dict()
    audit.record(db, actor=who.username, action="pqc.demo_run", entity_type="pqc_algorithm", entity_id=req.algorithm,
                 details={"provider": result["provider"], "ok": result["ok"]})
    db.commit()
    return result


@router.post("/interoperability/library-check")
def library_check(req: Algo, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    if reg.BY_NAME[req.algorithm].algorithm not in ("ML-KEM", "ML-DSA"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "cross-check is available for ML-KEM and ML-DSA only")
    result = _exclusive(lambda: pqc_demos.cross_check(req.algorithm))
    audit.record(db, actor=who.username, action="pqc.library_check_run", entity_type="pqc_algorithm",
                 entity_id=req.algorithm, details={"ok": result["ok"]})
    db.commit()
    return result


@router.post("/interoperability/tls-check")
def tls_check(req: TlsRequest, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    result = _exclusive(lambda: pqc_demos.tls_check(req.kex_group, req.certificate_algorithm))
    audit.record(db, actor=who.username, action="pqc.tls_check_run", entity_type="pqc_algorithm",
                 entity_id=f"{req.kex_group}+{req.certificate_algorithm}", details={"ok": result["ok"]})
    db.commit()
    return result


@router.post("/benchmark")
def benchmark(req: BenchRequest, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    result = _exclusive(lambda: pqc_bench.run(req.algorithms, req.iterations, req.include_classical))
    audit.record(db, actor=who.username, action="pqc.benchmark_run", entity_type="pqc_algorithm",
                 entity_id=",".join(req.algorithms), details={"iterations": req.iterations})
    db.commit()
    return result
