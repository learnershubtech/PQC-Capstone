import pytest
from sqlalchemy import text

from app import audit_service as audit
from app.database import get_db
from app.main import app
from app.models import AuditEvent

ASSET = {
    "asset_id": "T-001", "application": "Test App", "environment": "Test", "owner": "QA",
    "protocol": "TLS 1.3", "key_establishment": "ECDHE", "signature_algorithm": "ECDSA",
    "data_lifetime": 10, "sensitivity": 20, "exposure": 30, "crypto_criticality": 40,
    "migration_complexity": 50,
}


def db_session():
    gen = app.dependency_overrides[get_db]()
    return gen, next(gen)


def make_events(client, n=3):
    for i in range(n):
        client.post("/assets", json={**ASSET, "asset_id": f"T-{i:03d}"})
    client.set_roles("pqc-admin")


def test_events_are_recorded_with_actor_and_chain(client):
    make_events(client)
    events = client.get("/audit/events").json()
    assert [e["seq"] for e in events] == [3, 2, 1]
    assert events[0]["actor"] == "test-user" and events[0]["action"] == "asset.created"
    assert events[2]["prev_hash"] == "0" * 64
    assert events[1]["prev_hash"] == events[2]["hash"]


def test_clean_chain_verifies(client):
    make_events(client)
    body = client.get("/audit/verify").json()
    assert body["valid"] is True and body["events_checked"] == 3 and body["first_broken_seq"] is None


def test_empty_log_verifies(client):
    client.set_roles("pqc-admin")
    assert client.get("/audit/verify").json()["valid"] is True


def test_modified_event_is_detected(client):
    make_events(client)
    gen, db = db_session()
    db.execute(text("UPDATE audit_events SET actor='mallory' WHERE seq=2"))  # raw SQL bypasses ORM guard
    db.commit()
    body = client.get("/audit/verify").json()
    assert body["valid"] is False and body["first_broken_seq"] == 2


def test_deleted_middle_event_is_detected(client):
    make_events(client)
    _, db = db_session()
    db.execute(text("DELETE FROM audit_events WHERE seq=2"))
    db.commit()
    body = client.get("/audit/verify").json()
    assert body["valid"] is False and "gap" in body["reason"]


def test_truncation_only_detected_with_external_checkpoint(client):
    make_events(client)
    head = client.get("/audit/head").json()
    _, db = db_session()
    db.execute(text("DELETE FROM audit_events WHERE seq=3"))
    db.commit()
    # Chain alone still looks valid - this is the documented limitation...
    assert client.get("/audit/verify").json()["valid"] is True
    # ...but comparing with the externally stored head catches it.
    body = client.get("/audit/verify", params={"expected_head_seq": head["head_seq"],
                                               "expected_head_hash": head["head_hash"]}).json()
    assert body["valid"] is False and "checkpoint" in body["reason"]


def test_full_rewrite_with_recomputed_chain_is_NOT_detected_without_checkpoint(client):
    """Documents the limitation: an attacker who recomputes every hash defeats the chain alone."""
    make_events(client, 2)
    head = client.get("/audit/head").json()
    _, db = db_session()
    db.execute(text("DELETE FROM audit_events"))
    db.commit()
    # attacker rebuilds a different but self-consistent history
    audit.record(db, actor="attacker", action="asset.created", entity_type="asset", entity_id="X", details={})
    db.commit()
    assert client.get("/audit/verify").json()["valid"] is True
    forged = client.get("/audit/verify", params={"expected_head_hash": head["head_hash"]}).json()
    assert forged["valid"] is False  # external checkpoint exposes it


def test_orm_refuses_to_update_or_delete_events(client):
    make_events(client, 1)
    _, db = db_session()
    ev = db.get(AuditEvent, 1)
    ev.actor = "x"
    with pytest.raises(RuntimeError):
        db.commit()
    db.rollback()
    db.delete(db.get(AuditEvent, 1))
    with pytest.raises(RuntimeError):
        db.commit()


def test_audit_endpoints_require_admin(client):
    assert client.get("/audit/events").status_code == 403
    client.set_roles("pqc-viewer")
    assert client.get("/audit/verify").status_code == 403


def test_csv_import_assessment_and_rejection_are_audited(client):
    from pathlib import Path
    sample = (Path(__file__).parent.parent / "data" / "sample_assets.csv").read_bytes()
    client.post("/assets/import", files={"file": ("a.csv", sample, "text/csv")})
    client.post("/assets/import", files={"file": ("a.csv", sample, "text/csv")})  # duplicates -> rejected
    client.post("/assets/import", files={"file": ("b.csv", b"x,y\n1,2\n", "text/csv")})  # bad header
    client.post("/risk/assets/PAY-API-001/assess")
    client.set_roles("pqc-admin")
    actions = [e["action"] for e in reversed(client.get("/audit/events").json())]
    assert actions == ["csv.imported", "csv.import_rejected", "csv.import_rejected", "risk.assessed"]
    assert client.get("/audit/verify").json()["valid"] is True
