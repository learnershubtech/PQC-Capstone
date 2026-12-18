"""Signed audit checkpoints.

PROBLEM: a hash chain alone is tamper-EVIDENT only - an attacker who can rewrite the whole database can recompute every
hash. A checkpoint signs (head_seq, head_hash, time) with a key the database does not contain, so a rewritten history
cannot reproduce a valid signature for the original head.

HOW TO USE: create checkpoints regularly, EXPORT the returned document to storage the application cannot write
(WORM bucket, ticket, another team's repository), and verify later with the PUBLIC key. The copy inside the database
is convenient but is not trusted on its own (the attacker could delete it).

KEYS: signing seed from PQC_AUDIT_SIGNING_SEED (base64, 32 bytes) - ML-DSA-65 via the maintained `cryptography`
library. Verification uses PQC_AUDIT_PUBLIC_KEY if set (recommended: a verifier that never holds the seed), else the
public key derived from the seed. ML-DSA is used so long-lived audit evidence does not depend on a
quantum-vulnerable signature. No FIPS-validated module claim; seed protection is the operator's job (KMS/HSM advised).

LIMITS: only history up to each checkpoint is protected; events after the latest checkpoint are covered only by the
plain chain until the next one. Checkpoint frequency is a risk decision. Key compromise lets an attacker forge checkpoints.
"""
import base64
import binascii
import hashlib
import json
import os
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit_service as audit
from app.models import AuditCheckpoint, AuditEvent

ALGORITHM = "ML-DSA-65"
PAYLOAD_KEYS = {"v", "alg", "key_id", "head_seq", "head_hash", "events", "created_at"}


class CheckpointError(Exception):
    pass


class NotConfigured(CheckpointError):
    pass


def _b64(value: str, what: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value.strip() + "=" * (-len(value.strip()) % 4))
    except (binascii.Error, ValueError) as exc:
        raise NotConfigured(f"{what} is not valid base64") from exc


def _signing_key() -> mldsa.MLDSA65PrivateKey:
    seed = os.environ.get("PQC_AUDIT_SIGNING_SEED", "")
    if not seed.strip():
        raise NotConfigured("PQC_AUDIT_SIGNING_SEED is not configured; signed checkpoints are unavailable")
    raw = _b64(seed, "PQC_AUDIT_SIGNING_SEED")
    if len(raw) != 32:
        raise NotConfigured("PQC_AUDIT_SIGNING_SEED must be 32 bytes")
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(raw)


def _public_key() -> mldsa.MLDSA65PublicKey:
    pub = os.environ.get("PQC_AUDIT_PUBLIC_KEY", "")
    if pub.strip():
        try:
            return mldsa.MLDSA65PublicKey.from_public_bytes(_b64(pub, "PQC_AUDIT_PUBLIC_KEY"))
        except ValueError as exc:
            raise NotConfigured("PQC_AUDIT_PUBLIC_KEY is not a valid ML-DSA-65 public key") from exc
    return _signing_key().public_key()


def key_id(public: mldsa.MLDSA65PublicKey) -> str:
    return hashlib.sha256(public.public_bytes_raw()).hexdigest()[:16]


def signing_configured() -> bool:
    try:
        _signing_key()
        return True
    except NotConfigured:
        return False


def public_key_info() -> dict:
    pub = _public_key()
    return {"algorithm": ALGORITHM, "key_id": key_id(pub),
            "public_key_b64": base64.urlsafe_b64encode(pub.public_bytes_raw()).decode(),
            "note": "Store this outside the database/application; it is what verifies exported checkpoints."}


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def create(db: Session, actor: str) -> dict:
    key = _signing_key()
    state = audit.verify_chain(db)
    if not state.valid:
        raise CheckpointError("refusing to sign: the audit chain does not currently verify (" + str(state.reason) + ")")
    if state.head_seq == 0:
        raise CheckpointError("the audit log is empty; nothing to checkpoint")
    payload = {"v": 1, "alg": ALGORITHM, "key_id": key_id(key.public_key()), "head_seq": state.head_seq,
               "head_hash": state.head_hash, "events": state.events_checked,
               "created_at": datetime.now(UTC).isoformat(timespec="seconds")}
    signature = base64.urlsafe_b64encode(key.sign(_canonical(payload))).decode()
    db.add(AuditCheckpoint(head_seq=state.head_seq, head_hash=state.head_hash, payload_json=json.dumps(payload),
                           signature_b64=signature, key_id=payload["key_id"], created_by=actor))
    audit.record(db, actor=actor, action="audit.checkpoint_created", entity_type="audit_log", entity_id=str(state.head_seq),
                 details={"head_seq": state.head_seq, "head_hash": state.head_hash, "key_id": payload["key_id"]})
    db.commit()
    return {"payload": payload, "signature": signature}


def stored(db: Session) -> list[dict]:
    return [{"payload": json.loads(c.payload_json), "signature": c.signature_b64}
            for c in db.scalars(select(AuditCheckpoint).order_by(AuditCheckpoint.id))]


def verify(db: Session, document: dict) -> dict:
    """Check an (ideally externally held) checkpoint against the current log. Never raises for bad input."""
    checks: dict[str, bool] = {}

    def fail(reason: str) -> dict:
        return {"valid": False, "reason": reason, "checks": checks}

    payload, signature = document.get("payload"), document.get("signature")
    if not isinstance(payload, dict) or not isinstance(signature, str) or set(payload) != PAYLOAD_KEYS:
        return fail("malformed checkpoint document")
    try:
        public = _public_key()
    except NotConfigured as exc:
        return fail(str(exc))
    checks["key_id_matches"] = payload.get("key_id") == key_id(public) and payload.get("alg") == ALGORITHM
    if not checks["key_id_matches"]:
        return fail("checkpoint was not signed by the configured key (or uses another algorithm)")
    try:
        public.verify(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)), _canonical(payload))
        checks["signature_valid"] = True
    except (InvalidSignature, binascii.Error, ValueError):
        checks["signature_valid"] = False
        return fail("signature is invalid: the checkpoint was altered or forged")
    chain = audit.verify_chain(db)
    checks["chain_internally_valid"] = bool(chain.valid)
    if not chain.valid:
        return fail("the audit chain is internally inconsistent: " + str(chain.reason))
    seq = payload["head_seq"]
    event = db.scalars(select(AuditEvent).where(AuditEvent.seq == seq)).first() if isinstance(seq, int) else None
    checks["event_at_checkpoint_exists"] = event is not None
    if event is None:
        return fail(f"event {seq} named by the checkpoint is missing: the log was truncated or rewritten")
    checks["history_matches_checkpoint"] = event.hash == payload["head_hash"]
    if not checks["history_matches_checkpoint"]:
        return fail(f"event {seq} differs from what was signed: history before the checkpoint was rewritten")
    return {"valid": True, "reason": None, "checks": checks, "checkpoint_head_seq": seq,
            "current_head_seq": chain.head_seq, "events_since_checkpoint": chain.head_seq - seq,
            "note": "History up to the checkpoint is intact; events after it are covered only by the plain chain."}
