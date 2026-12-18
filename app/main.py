"""FastAPI entry point for the Enterprise Quantum Readiness & Cryptographic Agility Platform."""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import models  # noqa: F401  (registers tables on Base.metadata)
from app.database import Base, engine, get_db
from app.routes import ai, governance, inventory, pki, portfolio, pqc, risk
from app.security import SecurityMiddleware


@asynccontextmanager
async def lifespan(_: FastAPI):
    Path("data").mkdir(exist_ok=True)
    Base.metadata.create_all(engine)  # prototype only; Alembic migrations later
    yield


app = FastAPI(
    title="Enterprise Quantum Readiness & Cryptographic Agility Platform",
    version="0.9.0",
    description="Local-first prototype. All data is synthetic. Protected by Keycloak (OIDC) bearer tokens.",
    lifespan=lifespan,
)
app.add_middleware(SecurityMiddleware)
app.include_router(inventory.router)
app.include_router(risk.router)
app.include_router(pki.router)
app.include_router(pqc.router)
app.include_router(ai.router)
app.include_router(portfolio.router)
app.include_router(governance.audit_router)
app.include_router(governance.policy_router)
app.include_router(governance.evidence_router)


@app.get("/health", tags=["system"])
def health(db: Session = Depends(get_db)) -> dict:
    """Liveness plus a database round-trip check."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok"}
