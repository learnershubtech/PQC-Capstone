"""Maintenance operations that touch every encrypted column (migration to encryption, key rotation)."""
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from app import audit_service as audit
from app.encryption import EncryptedText
from app.models import AiRecommendation, Asset, Evidence, KnowledgeChunk

ENCRYPTED_COLUMNS = {
    Asset: ["dependencies"], Evidence: ["description"], KnowledgeChunk: ["text"],
    AiRecommendation: ["content_json", "guardrail_json"],
}


def reencrypt_all(db: Session, actor: str) -> dict[str, int]:
    """Rewrite every encrypted column with the ACTIVE key. Plaintext legacy rows become encrypted; rows under an old
    key id move to the new one. Reading decrypts with the whole keyring, so old keys must still be loaded.
    Returns rows rewritten per table. Run after configuring keys; it is idempotent."""
    counts: dict[str, int] = {}
    for model, columns in ENCRYPTED_COLUMNS.items():
        for col in columns:
            if not isinstance(model.__table__.c[col].type, EncryptedText):
                raise RuntimeError(f"{model.__name__}.{col} is not encrypted")
        n = 0
        for row in db.scalars(select(model)):
            for col in columns:
                if getattr(row, col) is not None:
                    flag_modified(row, col)
            n += 1
        counts[model.__tablename__] = n
    audit.record(db, actor=actor, action="maintenance.reencrypt", entity_type="database", entity_id="all",
                 details={"rows": counts})
    db.commit()
    return counts
