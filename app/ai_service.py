"""Orchestration: context -> retrieval -> provider -> guardrails -> pending recommendation -> human decision."""
import json
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import ai_context, ai_guardrails, ai_providers, knowledge_service
from app import audit_service as audit
from app.models import AiRecommendation, Asset, _utcnow

PROVIDERS = ("offline-rules", "anthropic", "ollama")
MODEL_PROVIDERS = ("anthropic", "ollama")
DISCLAIMER = ("Advisory draft. Not approved, not applied. Facts come from the inventory and rules, assumptions are listed "
              "explicitly, and recommendations are suggestions that require human approval. No change has been made.")


class AiError(Exception):
    pass


class NotFound(AiError):
    pass


def _compose(ctx, out, passages) -> dict:
    return {
        "asset_id": ctx.asset_id,
        "facts": [f.__dict__ for f in ctx.facts],
        "assumptions": {k: v for k, v in ctx.assumptions.items()},
        "missing_evidence": [m.__dict__ for m in ctx.missing_evidence],
        "narrative": out.model_dump(),
        "retrieved_passages": [
            {"id": p.cid, "doc_id": p.doc_id, "title": p.title, "source_type": p.source_type, "heading": p.heading,
             "excerpt": p.text[:300], "score": p.score} for p in passages
        ],
        "disclaimer": DISCLAIMER,
    }


def generate(db: Session, asset_id: str, provider: str, actor: str, client=None, post=None) -> AiRecommendation:
    if provider not in PROVIDERS:
        raise AiError(f"provider must be one of {PROVIDERS}")
    asset = db.scalar(select(Asset).where(Asset.asset_id == asset_id))
    if asset is None:
        raise NotFound(f"asset '{asset_id}' not found")

    ctx = ai_context.build(db, asset)
    passages = knowledge_service.search(db, ctx.retrieval_query, k=4)

    result, fallback_reason, report = None, None, {"attempts": []}
    if provider in MODEL_PROVIDERS:
        try:
            if provider == "anthropic":
                result = ai_providers.anthropic_provider(ctx, passages, client=client)
            else:
                result = ai_providers.ollama_provider(ctx, passages, post=post)
            if result.external_payload_sha256:
                audit.record(db, actor=actor, action="ai.external_call" if provider == "anthropic" else "ai.local_model_call",
                             entity_type="asset", entity_id=asset_id,
                             details={"provider": provider, "model": result.model,
                                      "payload_sha256": result.external_payload_sha256,
                                      "payload_bytes": result.external_payload_bytes})
            output, violations = ai_guardrails.validate(result.raw, ctx, passages)
            report["attempts"].append({"provider": provider, "passed": output is not None, "violations": violations})
            if output is None:
                fallback_reason = "guardrails rejected the model output: " + "; ".join(violations[:3])
                result = None
        except ai_providers.ProviderError as exc:
            fallback_reason = str(exc)[:300]
            report["attempts"].append({"provider": provider, "passed": False, "violations": [fallback_reason]})
            result = None
    if result is None:
        result = ai_providers.offline_rules(ctx, passages)
        output, violations = ai_guardrails.validate(result.raw, ctx, passages)
        report["attempts"].append({"provider": "offline-rules", "passed": output is not None, "violations": violations})
    report["passed"] = output is not None

    status = "pending_review" if output is not None else "guardrail_failed"
    content = _compose(ctx, output, passages) if output is not None else {"asset_id": asset_id, "violations": violations}
    rec = AiRecommendation(
        rec_id=secrets.token_hex(8), asset_pk=asset.id, status=status, requested_provider=provider,
        provider=result.provider, model=result.model, is_llm=result.is_llm, fallback_reason=fallback_reason,
        context_sha256=ctx.sha256(), content_json=json.dumps(content), guardrail_json=json.dumps(report),
        retrieved_chunk_ids_json=json.dumps([p.chunk_id for p in passages]), requested_by=actor,
    )
    db.add(rec)
    audit.record(db, actor=actor, action="ai.recommendation_created", entity_type="asset", entity_id=asset_id,
                 details={"rec_id": rec.rec_id, "provider": rec.provider, "requested_provider": provider, "is_llm": rec.is_llm,
                          "status": status, "context_sha256": rec.context_sha256,
                          "content_sha256": __import__("hashlib").sha256(rec.content_json.encode()).hexdigest(),
                          "fallback": bool(fallback_reason), "chunks": json.loads(rec.retrieved_chunk_ids_json)})
    db.commit()
    db.refresh(rec)
    return rec


def get(db: Session, rec_id: str) -> AiRecommendation:
    rec = db.scalar(select(AiRecommendation).where(AiRecommendation.rec_id == rec_id))
    if rec is None:
        raise NotFound(f"recommendation '{rec_id}' not found")
    return rec


def decide(db: Session, rec_id: str, *, approve: bool, note: str, actor: str) -> AiRecommendation:
    rec = get(db, rec_id)
    if rec.status != "pending_review":
        raise AiError(f"recommendation is {rec.status}; only pending_review items can be decided")
    if rec.requested_by == actor:
        raise AiError("separation of duties: the requester cannot approve or reject their own recommendation")
    if approve:
        asset = db.get(Asset, rec.asset_pk)
        if ai_context.build(db, asset).sha256() != rec.context_sha256:
            raise AiError("the underlying facts changed since this recommendation was generated; regenerate it before approving")
    rec.status = "approved" if approve else "rejected"
    rec.decided_by, rec.decision_note, rec.decided_at = actor, note, _utcnow()
    audit.record(db, actor=actor, action="ai.recommendation_approved" if approve else "ai.recommendation_rejected",
                 entity_type="asset", entity_id=db.get(Asset, rec.asset_pk).asset_id,
                 details={"rec_id": rec.rec_id, "note": note, "provider": rec.provider, "is_llm": rec.is_llm,
                          "context_sha256": rec.context_sha256, "applied_changes": "none"})
    db.commit()
    db.refresh(rec)
    return rec


def to_dict(db: Session, rec: AiRecommendation, full: bool = True) -> dict:
    d = {
        "rec_id": rec.rec_id, "asset_id": db.get(Asset, rec.asset_pk).asset_id, "status": rec.status,
        "requested_provider": rec.requested_provider, "provider": rec.provider, "model": rec.model, "is_llm": rec.is_llm,
        "fallback_reason": rec.fallback_reason, "requested_by": rec.requested_by, "decided_by": rec.decided_by,
        "decision_note": rec.decision_note, "created_at": rec.created_at, "decided_at": rec.decided_at,
        "context_sha256": rec.context_sha256, "requires_human_approval": True,
        "changes_applied": "none - this platform never applies changes automatically",
    }
    if full:
        d["content"] = json.loads(rec.content_json)
        d["guardrails"] = json.loads(rec.guardrail_json)
    return d
