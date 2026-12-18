"""Final acceptance criteria from the master prompt (section 15), checked automatically where that is possible.

Criterion 13 ("Tests pass") is satisfied by this suite itself passing in CI/locally.
"""
import re
from pathlib import Path

from helpers import as_user, db_session, load_assets, load_pki, seed_knowledge
from sqlalchemy import select

from app.main import app
from app.models import Asset

ROOT = Path(__file__).parent.parent
DOCS = ROOT / "docs"
EXPECTED = {"PAY-API-001": 92.25, "CUST-DB-001": 86.5, "HR-APP-001": 58.0, "DEV-APP-001": 18.5}


def test_ac01_application_runs_locally(client):
    assert client.get("/health").json() == {"status": "ok", "database": "ok"}


def test_ac02_apis_are_documented_and_functional(client):
    spec = client.get("/openapi.json").json()
    paths = spec["paths"]
    for p in ("/assets", "/assets/import", "/risk/ranking", "/pki/assessment", "/policy/evaluate", "/pqc/demo",
              "/ai/assess/{asset_id}", "/audit/verify", "/portfolio/dashboard", "/portfolio/roadmap"):
        assert p in paths, p
    assert client.get("/docs").status_code == 200
    undocumented = [(m, p) for p, ops in paths.items() for m, op in ops.items()
                    if not (op.get("summary") or op.get("description"))]
    assert not undocumented


def test_ac03_sample_csv_imports_successfully(client):
    load_assets(client)
    assert len(client.get("/assets").json()) == 4


def test_ac04_assets_are_persisted_in_the_database(client):
    load_assets(client)
    rows = db_session().scalars(select(Asset)).all()  # a fresh session reads what was committed
    assert {a.asset_id for a in rows} == set(EXPECTED)


def test_ac05_risk_scores_match_expected_values(client):
    load_assets(client)
    client.post("/risk/assess")
    for asset_id, score in EXPECTED.items():
        assert client.get(f"/risk/assets/{asset_id}").json()["score"] == score


def test_ac06_assessment_summaries_are_generated(client):
    load_assets(client)
    client.post("/risk/assess")
    s = client.get("/risk/summary").json()
    assert s["assessed_assets"] == 4 and s["by_category"]["Critical"] == 2 and s["average_score"] == 63.81
    assert client.get("/portfolio/dashboard").json()["risk"]["assessed_assets"] == 4


def test_ac07_audit_events_can_be_verified(client):
    load_assets(client)
    as_user(client, "auditor", "pqc-admin")
    v = client.get("/audit/verify").json()
    assert v["valid"] is True and v["events_checked"] >= 1


def test_ac08_policies_can_be_evaluated(client):
    body = {"profile": "B", "environment": "Production", "key_establishment": "ML-KEM-768", "signature_algorithm": "ML-DSA-65"}
    d = client.post("/policy/evaluate", json=body).json()
    assert d["allowed"] is False and d["reasons"] and d["audit_seq"] >= 1


def test_ac09_pki_dependencies_can_be_represented(client):
    load_assets(client)
    load_pki(client)
    comps = {c["component_id"]: c for c in client.get("/pki/assessment").json()["components"]}
    assert comps["ISS-CA-TLS-01"]["chain"] == ["ISS-CA-TLS-01", "INT-CA-01", "ROOT-CA-01"]
    assert "PAY-API-001" in comps["ISS-CA-TLS-01"]["dependent_assets"]


def test_ac10_pqc_demonstrations_use_maintained_implementations(client):
    for algorithm in ("ML-KEM-768", "ML-DSA-65"):
        r = client.post("/pqc/demo", json={"algorithm": algorithm}).json()
        assert r["ok"] is True and r["provider"] in ("cryptography", "openssl-cli")
    reported = {p["id"]: p for p in client.get("/pqc/providers").json()["providers"]}
    assert reported["cryptography"]["verified_algorithms"] and "ML-KEM-768" in reported["cryptography"]["verified_algorithms"]


def test_ac11_ai_recommendations_are_evidence_based_and_auditable(client):
    load_assets(client)
    load_pki(client)
    seed_knowledge(client)
    as_user(client, "alice", "pqc-analyst")
    rec = client.post("/ai/assess/PAY-API-001", json={"provider": "offline-rules"}).json()
    content = rec["content"]
    assert all(f["source"] for f in content["facts"]) and content["assumptions"] and content["retrieved_passages"]
    assert all(r["fact_ids"] for r in content["narrative"]["recommendations"])
    as_user(client, "bob", "pqc-admin")
    events = client.get("/audit/events", params={"action": "ai.recommendation_created"}).json()
    assert rec["rec_id"] in events[0]["details_json"] and rec["context_sha256"] in events[0]["details_json"]


def test_ac12_human_approval_is_required_for_sensitive_decisions(client):
    load_assets(client)
    seed_knowledge(client)
    as_user(client, "alice", "pqc-analyst")
    rec = client.post("/ai/assess/PAY-API-001", json={}).json()
    assert rec["status"] == "pending_review" and rec["requires_human_approval"] is True
    as_user(client, "alice", "pqc-admin")
    assert client.post(f"/ai/recommendations/{rec['rec_id']}/decision",
                       json={"approve": True, "note": "approving my own draft"}).status_code == 409
    as_user(client, "alice", "pqc-analyst")
    assert client.put("/policy/production-pqc", json={"enabled": True, "approval_reference": "X-1"}).status_code == 403


def test_ac14_security_limitations_are_documented():
    for name, needle in (("threat-model.md", "Residual"), ("control-matrix.md", "Not implemented"),
                         ("project-status.md", "Outstanding"), ("devsecops.md", "Not done / not verified")):
        assert needle in (DOCS / name).read_text(), name


def test_ac15_architecture_diagrams_and_roadmap_are_complete():
    arch = (DOCS / "enterprise-architecture.md").read_text()
    assert arch.count("```mermaid") >= 9
    for section in ("Business problem", "capability map", "principles", "Context diagram", "Logical architecture",
                    "Application architecture", "Data architecture", "Security architecture", "PKI architecture",
                    "PQC migration architecture", "AI-assisted assessment architecture", "Integration architecture"):
        assert section.lower() in arch.lower(), section
    assert (DOCS / "migration-roadmap.md").read_text().count("Wave") >= 8


def test_ac15b_all_twenty_deliverables_have_a_home():
    homes = {  # deliverable number -> (file, heading text)
        **{n: ("enterprise-architecture.md", None) for n in range(1, 13)},
        13: ("threat-model.md", "Threats and mitigations"), 14: ("control-matrix.md", "Risk and control matrix"),
        15: ("control-matrix.md", "NIST PQC standards mapping"), 16: ("migration-roadmap.md", "Waves"),
        17: ("devsecops.md", "Gates"), 18: ("devsecops.md", "Test strategy"), 19: ("operational-model.md", "Runbooks"),
        20: ("executive-presentation.md", "Likely panel questions"),
    }
    for n, (fname, heading) in homes.items():
        path = DOCS / fname
        assert path.exists(), (n, fname)
        if heading:
            assert heading.lower() in path.read_text().lower(), (n, heading)


def test_ac16_demonstrable_to_a_review_panel():
    scenarios = (DOCS / "demo" / "scenarios.md").read_text()
    for letter in "ABCDE":
        assert f"## Scenario {letter} " in scenarios
    assert "synthetic" in scenarios.lower()
    page = (DOCS / "demo" / "dashboard.html").read_text()
    assert "Synthetic" in page and "<script" not in page.lower()


def test_all_documents_state_the_data_is_synthetic_or_project_defined():
    for name in ("enterprise-architecture.md", "threat-model.md", "control-matrix.md", "migration-roadmap.md",
                 "executive-presentation.md", "demo-guide.md"):
        text = (DOCS / name).read_text().lower()
        assert "synthetic" in text or "project-defined" in text, name


def test_every_test_cited_in_the_docs_exists():
    """The control matrix and threat model cite tests as `tests/<file>::<test>`; they must not rot."""
    pattern = re.compile(r"`(tests/test_\w+\.py)::(test_\w+)`")
    cited = 0
    for name in ("control-matrix.md", "threat-model.md", "migration-roadmap.md"):
        for file, test in pattern.findall((DOCS / name).read_text()):
            source = (ROOT / file).read_text()
            assert re.search(rf"^def {test}\(", source, re.M), f"{name} cites missing test {file}::{test}"
            cited += 1
    assert cited >= 50


def test_control_matrix_has_no_unmarked_empty_evidence():
    rows = [ln for ln in (DOCS / "control-matrix.md").read_text().splitlines() if re.match(r"\| C-\d\d ", ln)]
    assert len(rows) == 26
    for ln in rows:
        cells = [c.strip() for c in ln.strip("|").split("|")]
        status, evidence = cells[4], cells[5]
        if "Not implemented" in status:
            continue
        assert evidence != "-", ln  # every implemented/partial control names evidence (a test or a documented gate)
    assert app.title
