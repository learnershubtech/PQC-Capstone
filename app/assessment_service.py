"""Risk assessment orchestration: run the engine, persist append-only history, rank and summarise."""
import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit_service as audit
from app import risk_engine
from app.models import Asset, RiskAssessment
from app.schemas import AssessmentRead, RankedAsset, RiskSummary

MODEL_VERSION = "risk-v1"  # bump whenever weights, thresholds or rules change


def assess_asset(db: Session, asset: Asset, assessed_by: str, *, commit: bool = True) -> RiskAssessment:
    inputs = {
        "data_lifetime": asset.data_lifetime,
        "sensitivity": asset.sensitivity,
        "exposure": asset.exposure,
        "crypto_criticality": asset.crypto_criticality,
        "migration_complexity": asset.migration_complexity,
    }
    result = risk_engine.assess(**inputs)
    record = RiskAssessment(
        asset_pk=asset.id,
        score=float(result.score),
        category=result.category,
        explanation=result.explanation,
        migration_complexity=result.migration_complexity,
        complexity_band=result.complexity_band,
        recommended_action=result.recommended_action,
        inputs_json=json.dumps(
            {"inputs": inputs, "weights": {k: str(v) for k, v in risk_engine.DEFAULT_WEIGHTS.items()}},
            sort_keys=True,
        ),
        model_version=MODEL_VERSION,
        assessed_by=assessed_by,
    )
    db.add(record)
    audit.record(db, actor=assessed_by, action="risk.assessed", entity_type="asset",
                 entity_id=asset.asset_id,
                 details={"score": float(result.score), "category": result.category,
                          "model_version": MODEL_VERSION})
    if commit:
        db.commit()
        db.refresh(record)
    return record


def assess_all(db: Session, assessed_by: str) -> int:
    assets = list(db.scalars(select(Asset)))
    for asset in assets:
        assess_asset(db, asset, assessed_by, commit=False)
    db.commit()
    return len(assets)


def to_read(record: RiskAssessment, asset_id: str) -> AssessmentRead:
    return AssessmentRead(
        asset_id=asset_id, score=record.score, category=record.category,
        explanation=record.explanation, migration_complexity=record.migration_complexity,
        complexity_band=record.complexity_band, recommended_action=record.recommended_action,
        model_version=record.model_version, assessed_by=record.assessed_by,
        assessed_at=record.assessed_at,
    )


def history(db: Session, asset: Asset) -> list[AssessmentRead]:
    rows = db.scalars(
        select(RiskAssessment).where(RiskAssessment.asset_pk == asset.id).order_by(RiskAssessment.id.desc())
    )
    return [to_read(r, asset.asset_id) for r in rows]


def _latest_pairs(db: Session) -> list[tuple[Asset, RiskAssessment]]:
    latest = select(func.max(RiskAssessment.id)).group_by(RiskAssessment.asset_pk).scalar_subquery()
    stmt = (
        select(Asset, RiskAssessment)
        .join(RiskAssessment, RiskAssessment.asset_pk == Asset.id)
        .where(RiskAssessment.id.in_(latest))
    )
    return [(a, r) for a, r in db.execute(stmt)]


def ranking(db: Session) -> list[RankedAsset]:
    """Highest score first; ties go to the LOWER migration complexity (quicker win), then asset_id."""
    pairs = sorted(_latest_pairs(db), key=lambda p: (-p[1].score, p[1].migration_complexity, p[0].asset_id))
    return [
        RankedAsset(
            rank=i, asset_id=a.asset_id, application=a.application, environment=a.environment,
            score=r.score, category=r.category, migration_complexity=r.migration_complexity,
            complexity_band=r.complexity_band, recommended_action=r.recommended_action,
        )
        for i, (a, r) in enumerate(pairs, start=1)
    ]


def summary(db: Session, top_n: int = 5) -> RiskSummary:
    ranked = ranking(db)
    by_category = {label: 0 for _, label in risk_engine.DEFAULT_THRESHOLDS}
    for item in ranked:
        by_category[item.category] += 1
    total = db.scalar(select(func.count(Asset.id))) or 0
    avg = round(sum(r.score for r in ranked) / len(ranked), 2) if ranked else None
    return RiskSummary(
        total_assets=total, assessed_assets=len(ranked), by_category=by_category,
        average_score=avg, highest_risk=ranked[:top_n],
    )
