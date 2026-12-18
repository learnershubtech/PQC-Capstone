from pathlib import Path

SAMPLE = Path(__file__).parent.parent / "data" / "sample_assets.csv"

VALID = {
    "asset_id": "T-001", "application": "Test App", "environment": "Test",
    "owner": "QA", "protocol": "TLS 1.3", "key_establishment": "ECDHE",
    "signature_algorithm": "ECDSA", "data_lifetime": 10, "sensitivity": 20,
    "exposure": 30, "crypto_criticality": 40, "migration_complexity": 50,
}


def upload(client, content: bytes, name="a.csv"):
    return client.post("/assets/import", files={"file": (name, content, "text/csv")})


def test_register_and_get(client):
    r = client.post("/assets", json=VALID)
    assert r.status_code == 201
    assert client.get("/assets/T-001").json()["application"] == "Test App"


def test_duplicate_rejected(client):
    client.post("/assets", json=VALID)
    assert client.post("/assets", json=VALID).status_code == 409


def test_missing_asset_404(client):
    assert client.get("/assets/NOPE").status_code == 404


def test_score_range_validated(client):
    assert client.post("/assets", json={**VALID, "exposure": 101}).status_code == 422


def test_unknown_field_rejected(client):
    assert client.post("/assets", json={**VALID, "admin": True}).status_code == 422


def test_formula_injection_rejected(client):
    r = client.post("/assets", json={**VALID, "application": "=HYPERLINK(\"http://evil\")"})
    assert r.status_code == 422


def test_sample_csv_imports_and_persists(client):
    r = upload(client, SAMPLE.read_bytes())
    assert r.status_code == 200
    assert r.json() == {"imported": 4, "errors": []}
    assert len(client.get("/assets").json()) == 4


def test_filtering_and_search(client):
    upload(client, SAMPLE.read_bytes())
    assert len(client.get("/assets", params={"environment": "Production"}).json()) == 3
    assert len(client.get("/assets", params={"signature_algorithm": "RSA"}).json()) == 1
    found = {a["asset_id"] for a in client.get("/assets", params={"q": "portal"}).json()}
    assert found == {"DEV-APP-001", "HR-APP-001"}  # SQLite LIKE is case-insensitive for ASCII
    assert len(client.get("/assets", params={"q": "%"}).json()) == 0  # wildcard is escaped


def test_import_is_atomic_on_bad_row(client):
    bad = SAMPLE.read_text().replace("90,95,90,95,70", "900,95,90,95,70")
    r = upload(client, bad.encode())
    assert r.json()["imported"] == 0 and r.json()["errors"][0]["row"] == 2
    assert client.get("/assets").json() == []


def test_reimport_reports_duplicates(client):
    upload(client, SAMPLE.read_bytes())
    r = upload(client, SAMPLE.read_bytes())
    assert r.json()["imported"] == 0 and len(r.json()["errors"]) == 4


def test_csv_missing_column_rejected(client):
    assert upload(client, b"asset_id,application\nX,Y\n").status_code == 422


def test_csv_unknown_column_rejected(client):
    header = SAMPLE.read_text().splitlines()[0] + ",evil\n"
    assert upload(client, header.encode()).status_code == 422


def test_csv_oversized_rejected(client):
    assert upload(client, b"a" * 1_000_001).status_code == 422


def test_csv_non_utf8_rejected(client):
    assert upload(client, b"\xff\xfe\x00bad").status_code == 422


def test_csv_formula_injection_rejected(client):
    bad = SAMPLE.read_text().replace("Payment API", "=cmd|' /C calc'!A0")
    r = upload(client, bad.encode())
    assert r.json()["imported"] == 0 and r.json()["errors"]
