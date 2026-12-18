import re
from datetime import date

from helpers import as_user, db_session, load_assets, load_pki
from sqlalchemy import text

from app import portfolio_service as ps

DIMS = ["pqc_certificate_algorithm", "certificate_profile_format", "ca_signing_capability",
        "client_server_support", "trust_chain_interoperability", "key_storage_hsm_support"]


def validate_ca(client, component_id):
    for d in DIMS:
        r = client.post(f"/pki/components/{component_id}/pqc-readiness",
                        json={"dimension": d, "status": "Validated", "evidence_reference": f"LAB-{d}"})
        assert r.status_code == 201, r.text


def add_evidence(client, asset_id):
    r = client.post(f"/assets/{asset_id}/evidence", json={"reference": "SCAN-2026-1", "description": "TLS config export"})
    assert r.status_code == 201, r.text


def wave_of(roadmap, asset_id):
    for w in roadmap["waves"]:
        for a in w["assets"]:
            if a["asset_id"] == asset_id:
                return w["wave"]


# ---------------- dashboard ----------------
def test_dashboard_on_empty_database(client):
    d = client.get("/portfolio/dashboard").json()
    assert d["inventory"]["total_assets"] == 0 and d["risk"]["assessed_assets"] == 0
    assert d["governance"]["audit_chain_valid"] is True
    assert any("No risk assessments" in c for c in d["caveats"])
    assert d["data_label"].startswith("Synthetic")


def test_dashboard_with_sample_data(client):
    load_assets(client)
    load_pki(client)
    client.post("/risk/assess")
    client.set_roles("pqc-viewer")
    d = client.get("/portfolio/dashboard").json()
    assert d["inventory"]["total_assets"] == 4
    assert d["inventory"]["quantum_vulnerable_key_establishment"] == 4
    assert d["inventory"]["assets_with_evidence"] == 0 and len(d["inventory"]["assets_without_evidence"]) == 4
    assert d["risk"]["by_category"] == {"Critical": 2, "High": 0, "Medium": 1, "Low": 1}
    assert [r["asset_id"] for r in d["risk"]["top_risks"]][:2] == ["PAY-API-001", "CUST-DB-001"]
    assert d["risk"]["average_score"] == 63.81
    assert d["harvest_now_decrypt_later"]["flagged_assets"] == ["CUST-DB-001", "PAY-API-001"]
    assert d["pki"]["components"] == 4 and d["pki"]["certificates"] == 4
    assert d["governance"]["production_pqc_enabled"] is False


def test_dashboard_never_claims_readiness(client):
    load_assets(client)
    load_pki(client)
    validate_ca(client, "ISS-CA-TLS-01")
    text_ = str(client.get("/portfolio/dashboard").json()).lower()
    assert "no asset is represented as quantum-safe" in text_
    for phrase in ("quantum-safe", "migration-ready", "fully compliant", "production-ready"):
        for m in re.finditer(re.escape(phrase), text_):
            window = text_[max(0, m.start() - 45):m.start()]
            assert any(n in window for n in ("not ", "no ", "nor ", "never ")), f"un-negated '{phrase}': ...{window}"


def test_dashboard_requires_authentication(raw_client):
    assert raw_client.get("/portfolio/dashboard").status_code in (401, 503)
    assert raw_client.get("/portfolio/roadmap").status_code in (401, 503)


def test_expiring_certificates_use_the_given_date(client):
    load_assets(client)
    load_pki(client)
    db = db_session()
    near = ps.dashboard(db, today=date(2026, 12, 18))["pki"]["expiring_certificates"]
    far = ps.dashboard(db, today=date(2025, 1, 1))["pki"]["expiring_certificates"]
    assert any(c["serial"] == "1001" and c["days_left"] == 23 for c in near)
    assert not any(c["serial"] == "1001" for c in far)
    assert all(c["days_left"] <= ps.CERT_EXPIRY_WARNING_DAYS for c in near)


def test_dashboard_detects_audit_tampering(client):
    load_assets(client)
    assert client.get("/portfolio/dashboard").json()["governance"]["audit_chain_valid"] is True
    db = db_session()
    db.execute(text("UPDATE audit_events SET actor='attacker' WHERE seq=1"))  # raw SQL bypasses the ORM guard
    db.commit()
    assert client.get("/portfolio/dashboard").json()["governance"]["audit_chain_valid"] is False


def test_hndl_screen_thresholds_are_project_defined_and_reported(client):
    load_assets(client)
    s = client.get("/portfolio/dashboard").json()["harvest_now_decrypt_later"]["screen"]
    assert "project-defined" in s and str(ps.HNDL_LIFETIME_THRESHOLD) in s


# ---------------- roadmap ----------------
def test_everything_starts_in_wave_zero_without_evidence(client):
    load_assets(client)
    load_pki(client)
    client.post("/risk/assess")
    r = client.get("/portfolio/roadmap").json()
    assert [w["wave"] for w in r["waves"]] == list(ps.WAVES)
    assert len(r["waves"][0]["assets"]) == 4 and all(not w["assets"] for w in r["waves"][1:])
    first = r["waves"][0]["assets"]
    assert [a["asset_id"] for a in first] == ["PAY-API-001", "CUST-DB-001", "HR-APP-001", "DEV-APP-001"]  # by risk score
    assert all(a["blocking_evidence"] for a in first)
    assert "not estimated" in r["not_estimated"].lower()


def test_evidence_moves_non_production_to_pilot_but_production_never_past_wave_two(client):
    load_assets(client)
    load_pki(client)
    client.post("/risk/assess")
    for a in ("DEV-APP-001", "PAY-API-001"):
        add_evidence(client, a)
    validate_ca(client, "ISS-CA-LEGACY-02")
    validate_ca(client, "ISS-CA-TLS-01")
    r = client.get("/portfolio/roadmap").json()
    assert wave_of(r, "DEV-APP-001") == ps.WAVES[1]
    assert wave_of(r, "PAY-API-001") == ps.WAVES[2]
    assert wave_of(r, "CUST-DB-001") == ps.WAVES[0]  # still no evidence
    assert r["waves"][3]["assets"] == []  # the platform never schedules a production change by itself


def test_even_with_production_pqc_enabled_no_asset_enters_wave_three(client):
    load_assets(client)
    load_pki(client)
    client.post("/risk/assess")
    for a in ("PAY-API-001", "CUST-DB-001", "HR-APP-001", "DEV-APP-001"):
        add_evidence(client, a)
    for ca in ("ISS-CA-LEGACY-02", "ISS-CA-TLS-01"):
        validate_ca(client, ca)
    as_user(client, "admin-a", "pqc-admin")
    client.put("/policy/production-pqc", json={"enabled": True, "approval_reference": "CAB-2026-0001"})
    r = client.get("/portfolio/roadmap").json()
    assert r["waves"][3]["assets"] == []


def test_asset_without_quantum_vulnerable_algorithm_stays_in_wave_zero(client):
    body = {"asset_id": "SSH-1", "application": "Bastion", "environment": "Test", "owner": "Infra", "protocol": "SSH",
            "key_establishment": "ML-KEM-768", "signature_algorithm": "ML-DSA-65",
            "data_lifetime": 20, "sensitivity": 20, "exposure": 20, "crypto_criticality": 20, "migration_complexity": 20}
    assert client.post("/assets", json=body).status_code == 201
    client.post("/risk/assess")
    add_evidence(client, "SSH-1")
    r = client.get("/portfolio/roadmap").json()
    entry = next(a for a in r["waves"][0]["assets"] if a["asset_id"] == "SSH-1")
    assert "No quantum-vulnerable" in entry["reason"] and "confirm the inventory entry" in entry["reason"]


def test_roadmap_orders_by_risk_then_complexity(client):
    load_assets(client)
    client.post("/risk/assess")
    r = client.get("/portfolio/roadmap").json()
    scores = [a["risk_score"] for a in r["waves"][0]["assets"]]
    assert scores == sorted(scores, reverse=True)
