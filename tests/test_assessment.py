from pathlib import Path

SAMPLE = Path(__file__).parent.parent / "data" / "sample_assets.csv"


def load(client):
    client.post("/assets/import", files={"file": ("a.csv", SAMPLE.read_bytes(), "text/csv")})


def test_assess_all_and_ranking_match_expected_scores(client):
    load(client)
    assert client.post("/risk/assess").json() == {"assessed": 4}
    ranking = client.get("/risk/ranking").json()
    assert [(r["asset_id"], r["score"], r["category"], r["rank"]) for r in ranking] == [
        ("PAY-API-001", 92.25, "Critical", 1),
        ("CUST-DB-001", 86.5, "Critical", 2),
        ("HR-APP-001", 58.0, "Medium", 3),
        ("DEV-APP-001", 18.5, "Low", 4),
    ]


def test_summary_metrics(client):
    load(client)
    client.post("/risk/assess")
    s = client.get("/risk/summary").json()
    assert s["total_assets"] == 4 and s["assessed_assets"] == 4
    assert s["by_category"] == {"Critical": 2, "High": 0, "Medium": 1, "Low": 1}
    assert s["average_score"] == 63.81
    assert "not NIST" in s["note"]


def test_history_is_append_only_and_records_assessor(client):
    load(client)
    client.post("/risk/assets/PAY-API-001/assess")
    client.post("/risk/assets/PAY-API-001/assess")
    history = client.get("/risk/assets/PAY-API-001/history").json()
    assert len(history) == 2 and history[0]["assessed_by"] == "test-user"
    assert history[0]["model_version"] == "risk-v1"


def test_latest_assessment_and_explanation(client):
    load(client)
    assert client.get("/risk/assets/PAY-API-001").status_code == 404  # not assessed yet
    client.post("/risk/assets/PAY-API-001/assess")
    body = client.get("/risk/assets/PAY-API-001").json()
    assert body["score"] == 92.25 and "Largest contributor" in body["explanation"]
    assert body["complexity_band"] == "High"


def test_unknown_asset_404(client):
    assert client.post("/risk/assets/NOPE/assess").status_code == 404


def test_viewer_can_read_but_not_assess(client):
    load(client)
    client.post("/risk/assess")
    client.set_roles("pqc-viewer")
    assert client.get("/risk/summary").status_code == 200
    assert client.post("/risk/assess").status_code == 403
