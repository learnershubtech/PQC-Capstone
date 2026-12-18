"""FastAPI entry point for the Enterprise Quantum Readiness & Cryptographic Agility Platform."""
from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db

app = FastAPI(
    title="Enterprise Quantum Readiness & Cryptographic Agility Platform",
    version="0.1.0",
    description="Local-first prototype. All data is synthetic.",
)


@app.get("/health", tags=["system"])
def health(db: Session = Depends(get_db)) -> dict:
    """Liveness plus a database round-trip check."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok"}
