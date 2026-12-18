ASSET = {
    "asset_id": "T-001", "application": "Test App", "environment": "Test", "owner": "QA",
    "protocol": "TLS 1.3", "key_establishment": "ECDHE", "signature_algorithm": "ECDSA",
    "data_lifetime": 10, "sensitivity": 20, "exposure": 30, "crypto_criticality": 40,
    "migration_complexity": 50,
}
EVIDENCE = {"reference": "JIRA-1234 tls-config-export", "description": "nginx TLS config export",
            "content_sha256": "a" * 64}


def test_add_and_list_evidence_and_audit(client):
    client.post("/assets", json=ASSET)
    assert client.post("/assets/T-001/evidence", json=EVIDENCE).status_code == 201
    items = client.get("/assets/T-001/evidence").json()
    assert len(items) == 1 and items[0]["submitted_by"] == "test-user"
    client.set_roles("pqc-admin")
    assert client.get("/audit/events", params={"action": "evidence.added"}).json()


def test_evidence_validation(client):
    client.post("/assets", json=ASSET)
    assert client.post("/assets/T-001/evidence", json={**EVIDENCE, "content_sha256": "xyz"}).status_code == 422
    assert client.post("/assets/T-001/evidence", json={**EVIDENCE, "reference": "=cmd()"}).status_code == 422
    assert client.post("/assets/NOPE/evidence", json=EVIDENCE).status_code == 404


def test_viewer_cannot_add_evidence(client):
    client.post("/assets", json=ASSET)
    client.set_roles("pqc-viewer")
    assert client.post("/assets/T-001/evidence", json=EVIDENCE).status_code == 403
    assert client.get("/assets/T-001/evidence").status_code == 200
