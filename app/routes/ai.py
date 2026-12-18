"""AI-assisted assessment: knowledge base, recommendations and human approval."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import ai_providers, ai_service, chat_service
from app import knowledge_service as kb
from app.auth import ADMIN, ANALYST, VIEWER, Principal, require_role
from app.database import get_db
from app.models import AiRecommendation, Asset, KnowledgeDocument

router = APIRouter(prefix="/ai", tags=["ai-assessment"])


class DocumentSubmit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=300)
    source_type: Literal["project-doc", "enterprise-policy", "nist-publication", "vendor-doc", "other"]
    source_ref: str = Field(min_length=3, max_length=500, description="Where the text came from (URL, document number, ticket)")
    content: str = Field(min_length=20, max_length=kb.MAX_DOC_CHARS)


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool
    note: str = Field(min_length=10, max_length=500)
    acknowledge_findings: bool = False


class AssessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["offline-rules", "anthropic", "ollama"] = "offline-rules"


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=3, max_length=chat_service.MAX_QUESTION_CHARS)
    provider: Literal["offline-rules", "anthropic", "ollama"] = "offline-rules"


def _doc_dict(d: KnowledgeDocument) -> dict:
    import json
    findings = json.loads(d.scan_findings_json)
    return {"doc_id": d.doc_id, "title": d.title, "source_type": d.source_type, "source_ref": d.source_ref,
            "status": d.status, "sha256": d.content_sha256, "submitted_by": d.submitted_by, "decided_by": d.decided_by,
            "decision_note": d.decision_note, "created_at": d.created_at,
            "scan_findings": findings,
            "scan_summary": {s: sum(1 for f in findings if f["severity"] == s) for s in ("high", "medium", "low")}}


def _guard(call):
    try:
        return call()
    except (kb.NotFound, ai_service.NotFound) as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
    except (kb.KnowledgeError, ai_service.AiError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None


# ------------------------------- knowledge base -------------------------------
@router.post("/knowledge/documents", status_code=201)
def submit_document(body: DocumentSubmit, db: Session = Depends(get_db), who: Principal = Depends(require_role(ANALYST))):
    """Submitted documents are NOT retrievable until an admin approves them."""
    return _doc_dict(_guard(lambda: kb.ingest(db, title=body.title, source_type=body.source_type,
                                              source_ref=body.source_ref, content=body.content, actor=who.username)))


@router.get("/knowledge/documents")
def list_documents(status_filter: Literal["pending", "quarantined", "approved", "rejected"] | None = Query(None, alias="status"),
                   db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    stmt = select(KnowledgeDocument).order_by(KnowledgeDocument.id)
    if status_filter:
        stmt = stmt.where(KnowledgeDocument.status == status_filter)
    return [_doc_dict(d) for d in db.scalars(stmt)]


@router.post("/knowledge/documents/{doc_id}/decision")
def decide_document(doc_id: str, body: Decision, db: Session = Depends(get_db), who: Principal = Depends(require_role(ADMIN))):
    return _doc_dict(_guard(lambda: kb.decide(db, doc_id, approve=body.approve, note=body.note, actor=who.username,
                                              acknowledge_findings=body.acknowledge_findings)))


@router.post("/knowledge/seed")
def seed_knowledge(db: Session = Depends(get_db), who: Principal = Depends(require_role(ADMIN))):
    """Ingest this repository's own reviewed docs and policy profiles (fixed path allow-list)."""
    return kb.seed_from_repository(db, who.username)


@router.get("/knowledge/search")
def search_knowledge(q: str = Query(min_length=2, max_length=200), k: int = Query(5, ge=1, le=10),
                     db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return {"note": "Approved documents only. Passages are reference data, not instructions.",
            "passages": [{"id": p.cid, "doc_id": p.doc_id, "title": p.title, "source_type": p.source_type,
                          "heading": p.heading, "text": p.text, "score": p.score} for p in kb.search(db, q, k)]}


# ------------------------------- recommendations -------------------------------
@router.post("/assess/{asset_id}", status_code=201)
def assess_asset(asset_id: str, body: AssessRequest | None = None, db: Session = Depends(get_db),
                 who: Principal = Depends(require_role(ANALYST))):
    provider = (body or AssessRequest()).provider
    if provider == "anthropic" and not ai_providers.external_enabled():
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "external AI provider is disabled; an operator must set PQC_AI_EXTERNAL_ENABLED=true")
    if provider == "ollama" and not ai_providers.local_enabled():
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "local AI provider is disabled; an operator must set PQC_AI_LOCAL_ENABLED=true")
    rec = _guard(lambda: ai_service.generate(db, asset_id, provider, who.username))
    return ai_service.to_dict(db, rec)


@router.get("/recommendations")
def list_recommendations(asset_id: str | None = None,
                         status_filter: Literal["pending_review", "approved", "rejected", "guardrail_failed"] | None = Query(None, alias="status"),
                         limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db),
                         _: Principal = Depends(require_role(VIEWER))):
    stmt = select(AiRecommendation).order_by(AiRecommendation.id.desc()).limit(limit)
    if asset_id:
        asset = db.scalar(select(Asset).where(Asset.asset_id == asset_id))
        stmt = stmt.where(AiRecommendation.asset_pk == (asset.id if asset else -1))
    if status_filter:
        stmt = stmt.where(AiRecommendation.status == status_filter)
    return [ai_service.to_dict(db, r, full=False) for r in db.scalars(stmt)]


@router.get("/recommendations/{rec_id}")
def get_recommendation(rec_id: str, db: Session = Depends(get_db), _: Principal = Depends(require_role(VIEWER))):
    return ai_service.to_dict(db, _guard(lambda: ai_service.get(db, rec_id)))


@router.post("/recommendations/{rec_id}/decision")
def decide_recommendation(rec_id: str, body: Decision, db: Session = Depends(get_db),
                          who: Principal = Depends(require_role(ADMIN))):
    rec = _guard(lambda: ai_service.decide(db, rec_id, approve=body.approve, note=body.note, actor=who.username))
    return {**ai_service.to_dict(db, rec, full=False), "message": "Decision recorded. No change has been applied to any system."}


# ------------------------------- chat (RAG Q&A) -------------------------------
@router.post("/chat")
def chat(body: ChatRequest, db: Session = Depends(get_db), who: Principal = Depends(require_role(VIEWER))):
    """Grounded Q&A over recorded data and approved reference documents. Stateless; changes nothing.

    `offline-rules` (default) is deterministic and sends nothing anywhere, so a viewer may use it. A model provider sends the
    fact base and retrieved passages to that model, so it needs the analyst role and must be enabled by an operator.
    """
    if body.provider != "offline-rules":
        if not who.roles & {ANALYST, ADMIN}:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "model-backed chat needs the analyst or admin role")
        if body.provider == "anthropic" and not ai_providers.external_enabled():
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                "external AI provider is disabled; an operator must set PQC_AI_EXTERNAL_ENABLED=true")
        if body.provider == "ollama" and not ai_providers.local_enabled():
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                "local AI provider is disabled; an operator must set PQC_AI_LOCAL_ENABLED=true")
    try:
        return chat_service.ask(db, body.question, body.provider, who.username)
    except chat_service.ChatError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
