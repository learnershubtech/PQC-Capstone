import base64
import copy
import os

import pytest
from helpers import db_session, load_assets
from sqlalchemy import text

from app import audit_service as audit
from app import checkpoint_service as cp


def seed():
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


@pytest.fixture()
def signed(client, monkeypatch):
    monkeypatch.setenv("PQC_AUDIT_SIGNING_SEED", seed())
    load_assets(client)
    client.set_user("admin-1")
    client.set_roles("pqc-admin")
    return client


def make(client):
    r = client.post("/audit/checkpoints")
    assert r.status_code == 201, r.text
    return r.json()


def test_checkpoint_is_signed_with_ml_dsa_65_and_verifies(signed):
    doc = make(signed)
    assert doc["payload"]["alg"] == "ML-DSA-65" and doc["payload"]["head_seq"] >= 1
    assert len(base64.urlsafe_b64decode(doc["signature"] + "==")) == 3309  # FIPS 204 ML-DSA-65 signature size
    v = signed.post("/audit/checkpoints/verify", json=doc).json()
    assert v["valid"] is True and all(v["checks"].values())


def test_events_after_a_checkpoint_are_reported_not_hidden(signed):
    doc = make(signed)
    signed.post("/risk/assess")
    v = signed.post("/audit/checkpoints/verify", json=doc).json()
    assert v["valid"] is True and v["events_since_checkpoint"] >= 2  # includes the checkpoint's own audit event
    assert "covered only by the plain chain" in v["note"]


def test_public_key_export(signed):
    info = signed.get("/audit/signing-key").json()
    assert info["algorithm"] == "ML-DSA-65" and len(base64.urlsafe_b64decode(info["public_key_b64"] + "==")) == 1952
    assert make(signed)["payload"]["key_id"] == info["key_id"]


def test_altered_checkpoint_is_rejected(signed):
    doc = make(signed)
    forged = copy.deepcopy(doc)
    forged["payload"]["head_hash"] = "0" * 64
    v = signed.post("/audit/checkpoints/verify", json=forged).json()
    assert v["valid"] is False and "signature is invalid" in v["reason"]


def test_signature_from_a_different_key_is_rejected(signed, monkeypatch):
    doc = make(signed)
    monkeypatch.setenv("PQC_AUDIT_SIGNING_SEED", seed())  # a different key now verifies
    v = signed.post("/audit/checkpoints/verify", json=doc).json()
    assert v["valid"] is False and "not signed by the configured key" in v["reason"]


@pytest.mark.parametrize("bad", [{}, {"payload": {}, "signature": "x"}, {"payload": "str", "signature": 1}])
def test_malformed_documents_are_rejected_not_crashing(signed, bad):
    assert signed.post("/audit/checkpoints/verify", json=bad).json()["valid"] is False


def test_full_rewrite_with_recomputed_chain_IS_detected_with_a_signed_checkpoint(signed):
    """The attack the plain chain cannot detect (tests/test_audit.py) is caught once a signed checkpoint exists."""
    doc = make(signed)  # exported copy held outside the database
    db = db_session()
    db.execute(text("DELETE FROM audit_events"))
    db.execute(text("DELETE FROM audit_checkpoints"))  # attacker also removes the stored copies
    db.commit()
    for i in range(doc["payload"]["head_seq"] + 2):  # a longer, self-consistent forged history
        audit.record(db, actor="attacker", action="asset.created", entity_type="asset", entity_id=f"X{i}", details={})
    db.commit()
    assert signed.get("/audit/verify").json()["valid"] is True  # the chain alone is fooled
    v = signed.post("/audit/checkpoints/verify", json=doc).json()
    assert v["valid"] is False and "rewritten" in v["reason"]


def test_truncation_is_detected(signed):
    doc = make(signed)
    db = db_session()
    db.execute(text(f"DELETE FROM audit_events WHERE seq >= {doc['payload']['head_seq']}"))
    db.commit()
    v = signed.post("/audit/checkpoints/verify", json=doc).json()
    assert v["valid"] is False and "truncated or rewritten" in v["reason"]


def test_refuses_to_sign_a_broken_chain(signed):
    db = db_session()
    db.execute(text("UPDATE audit_events SET actor='x' WHERE seq=1"))
    db.commit()
    r = signed.post("/audit/checkpoints")
    assert r.status_code == 409 and "does not currently verify" in r.json()["detail"]


def test_unconfigured_signing_fails_closed(client, monkeypatch):
    monkeypatch.delenv("PQC_AUDIT_SIGNING_SEED", raising=False)
    client.set_roles("pqc-admin")
    assert client.post("/audit/checkpoints").status_code == 503
    assert client.get("/audit/signing-key").status_code == 503


def test_verifier_can_use_only_the_public_key(signed, monkeypatch):
    doc = make(signed)
    pub = signed.get("/audit/signing-key").json()["public_key_b64"]
    monkeypatch.delenv("PQC_AUDIT_SIGNING_SEED")
    monkeypatch.setenv("PQC_AUDIT_PUBLIC_KEY", pub)
    assert signed.post("/audit/checkpoints/verify", json=doc).json()["valid"] is True
    assert signed.post("/audit/checkpoints").status_code == 503  # a verifier cannot sign


def test_bad_seed_is_rejected(client, monkeypatch):
    monkeypatch.setenv("PQC_AUDIT_SIGNING_SEED", base64.urlsafe_b64encode(b"short").decode())
    client.set_roles("pqc-admin")
    assert client.post("/audit/checkpoints").status_code == 503


def test_checkpoint_endpoints_require_admin_and_are_audited(signed):
    make(signed)
    assert any(e["action"] == "audit.checkpoint_created" for e in signed.get("/audit/events", params={"limit": 500}).json())
    signed.set_roles("pqc-analyst")
    assert signed.post("/audit/checkpoints").status_code == 403
    assert signed.get("/audit/checkpoints").status_code == 403
    assert signed.post("/audit/checkpoints/verify", json={}).status_code == 403


def test_verify_latest_stored_and_empty_case(signed):
    assert signed.post("/audit/checkpoints/verify").status_code == 404
    make(signed)
    assert signed.post("/audit/checkpoints/verify").json()["valid"] is True
    assert len(signed.get("/audit/checkpoints").json()) == 1


def test_dashboard_reports_checkpoint_status(signed, monkeypatch):
    d = signed.get("/portfolio/dashboard").json()["governance"]["audit_checkpoint"]
    assert d["signing_configured"] is True and d["latest_verified"] is None
    make(signed)
    d = signed.get("/portfolio/dashboard").json()["governance"]["audit_checkpoint"]
    assert d["latest_verified"] is True and d["stored_checkpoints"] == 1
    monkeypatch.delenv("PQC_AUDIT_SIGNING_SEED")
    page = signed.get("/portfolio/dashboard").json()
    assert any("NOT configured" in c for c in page["caveats"])
    assert cp.signing_configured() is False
