"""Application dependency graph."""
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, StringConstraints
from sqlalchemy.orm import Session

from app import dependency_service as deps
from app.auth import ANALYST, VIEWER, Principal, require_role
from app.database import get_db
from app.schemas import FORMULA_PREFIXES

router = APIRouter(tags=["dependencies"])
AssetId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,64}$")]


class DependencyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    depends_on: AssetId
    kind: Literal["calls", "authenticates-with", "trusts", "stores-data-in", "third-party"]
    note: Annotated[str, StringConstraints(max_length=200)] | None = None


def _guard(call):
    try:
        return call()
    except deps.NotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except deps.DependencyError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None


@router.post("/assets/{asset_id}/dependencies", status_code=201)
def add_dependency(asset_id: str, body: DependencyCreate, db: Session = Depends(get_db),
                   who: Principal = Depends(require_role(ANALYST))):
    """Record that this asset DEPENDS ON another (a change to the other can affect this one)."""
    if body.note and body.note.startswith(FORMULA_PREFIXES):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "note must not start with =, +, -, @, tab or carriage return")
    edge = _guard(lambda: deps.add_edge(db, asset_id, body.depends_on, body.kind, body.note, who.username))
    return {"asset_id": asset_id, "depends_on": body.depends_on, "kind": edge.kind, "note": edge.note}


@router.delete("/assets/{asset_id}/dependencies", status_code=204)
def remove_dependency(asset_id: str, depends_on: AssetId, kind: str, db: Session = Depends(get_db),
                      who: Principal = Depends(require_role(ANALYST))):
    """Remove a recorded dependency (audited)."""
    _guard(lambda: deps.remove_edge(db, asset_id, depends_on, kind, who.username))


@router.get("/assets/{asset_id}/dependencies")
def direct_dependencies(asset_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    """Direct dependencies and direct dependents of one asset."""
    return _guard(lambda: deps.direct(db, asset_id))


@router.get("/assets/{asset_id}/impact")
def impact(asset_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    """Transitive impact: who is affected if this asset changes, and what it relies on."""
    return _guard(lambda: deps.impact(db, asset_id))


@router.get("/dependencies/graph")
def graph(format: Literal["json", "mermaid"] = Query("json"), db: Session = Depends(get_db),
          _: Principal = Depends(require_role(VIEWER))):
    """Whole dependency graph with circular dependencies; `format=mermaid` returns a diagram source."""
    if format == "mermaid":
        return PlainTextResponse(deps.mermaid(db))
    return deps.graph(db)
