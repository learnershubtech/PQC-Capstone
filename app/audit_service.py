"""Tamper-evident audit log using a SHA-256 hash chain.

Each event stores the hash of the previous event, so editing or deleting a middle event breaks
every later link and verification reports the first broken sequence number.

LIMITATIONS (also documented in docs/audit-and-policy.md):
- An attacker who can rewrite the whole database can recompute the entire chain; the chain alone
  cannot detect that. Mitigation: periodically export the head (seq + hash, see /audit/head) to a
  separate trusted system (WORM storage, ticket, signed checkpoint) and pass it to /audit/verify.
- Deleting the most recent events leaves a valid (shorter) chain; only an external checkpoint
  detects truncation.
- Prototype records contain no secrets by design; never put tokens or personal data in `details`.
"""
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.models import AuditEvent

GENESIS_HASH = "0" * 64


def _canonical(seq, occurred_at, actor, action, entity_type, entity_id, details_json) -> str:
    return json.dumps(
        [seq, occurred_at, actor, action, entity_type, entity_id, details_json],
        separators=(",", ":"), ensure_ascii=True,
    )


def _hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


def record(db: Session, *, actor: str, action: str, entity_type: str, entity_id: str,
           details: dict | None = None) -> AuditEvent:
    """Add an event to the CURRENT transaction (caller commits), so a change and its audit
    record succeed or fail together."""
    last = db.scalars(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).first()
    seq = (last.seq + 1) if last else 1
    prev_hash = last.hash if last else GENESIS_HASH
    occurred_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    canonical = _canonical(seq, occurred_at, actor, action, entity_type, entity_id, details_json)
    ev = AuditEvent(
        seq=seq, occurred_at=occurred_at, actor=actor, action=action, entity_type=entity_type,
        entity_id=entity_id, details_json=details_json, prev_hash=prev_hash,
        hash=_hash(prev_hash, canonical),
    )
    db.add(ev)
    db.flush()  # primary key on seq rejects a concurrent writer forking the chain
    return ev


@dataclass
class VerificationResult:
    valid: bool
    events_checked: int
    head_seq: int
    head_hash: str
    first_broken_seq: int | None = None
    reason: str | None = None


def verify_chain(db: Session, *, expected_head_seq: int | None = None,
                 expected_head_hash: str | None = None) -> VerificationResult:
    prev_hash, expected_seq, checked = GENESIS_HASH, 1, 0
    for ev in db.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
        if ev.seq != expected_seq:
            return VerificationResult(False, checked, expected_seq - 1, prev_hash, expected_seq,
                                      "sequence gap (event deleted or inserted)")
        canonical = _canonical(ev.seq, ev.occurred_at, ev.actor, ev.action, ev.entity_type,
                               ev.entity_id, ev.details_json)
        if ev.prev_hash != prev_hash:
            return VerificationResult(False, checked, expected_seq - 1, prev_hash, ev.seq,
                                      "prev_hash does not match the previous event")
        if _hash(prev_hash, canonical) != ev.hash:
            return VerificationResult(False, checked, expected_seq - 1, prev_hash, ev.seq,
                                      "event content does not match its hash")
        prev_hash, expected_seq, checked = ev.hash, expected_seq + 1, checked + 1

    head_seq = expected_seq - 1
    if expected_head_seq is not None or expected_head_hash is not None:
        if expected_head_seq is not None and head_seq != expected_head_seq:
            return VerificationResult(False, checked, head_seq, prev_hash, None,
                                      f"head sequence {head_seq} differs from external checkpoint {expected_head_seq}")
        if expected_head_hash is not None and prev_hash != expected_head_hash:
            return VerificationResult(False, checked, head_seq, prev_hash, None,
                                      "head hash differs from external checkpoint")
    return VerificationResult(True, checked, head_seq, prev_hash)


def list_events(db: Session, *, limit: int = 100, offset: int = 0, action: str | None = None):
    stmt = select(AuditEvent).order_by(AuditEvent.seq.desc())
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    return list(db.scalars(stmt.limit(limit).offset(offset)))


# Application-level append-only guard: the ORM refuses to update or delete audit events.
# (Raw SQL by someone with database access can still bypass this - that is what verification detects.)
@event.listens_for(AuditEvent, "before_update")
@event.listens_for(AuditEvent, "before_delete")
def _forbid_mutation(mapper, connection, target):
    raise RuntimeError("audit events are append-only")
