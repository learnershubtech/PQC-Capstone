import json
from datetime import date
from pathlib import Path

import pytest

from app import pki_service as svc
from app.database import get_db
from app.main import app

DATA = Path(__file__).parent.parent / "data"
SAMPLE = json.loads((DATA / "sample_pki.json").read_text())
TODAY = date(2026, 12, 18)


def db_session():
    return next(app.dependency_overrides[get_db]())


@pytest.fixture()
def pki(client):
    csv = (DATA / "sample_assets.csv").read_bytes()
    assert client.post("/assets/import", files={"file": ("a.csv", csv, "text/csv")}).status_code == 200
    for c in SAMPLE["components"]:
        assert client.post("/pki/components", json=c).status_code == 201, c["component_id"]
    for p in SAMPLE["profiles"]:
        assert client.post("/pki/profiles", json=p).status_code == 201
    for c in SAMPLE["certificates"]:
        assert client.post("/pki/certificates", json=c).status_code == 201, c["serial"]
    for t in SAMPLE["trust"]:
        t = dict(t)
        assert client.post(f"/pki/components/{t.pop('component_id')}/trust", json=t).status_code == 201
    return client


def findings(db, **match):
    result = svc.assess(db, today=TODAY)
    return [f for f in result.findings if all(getattr(f, k) == v for k, v in match.items())]


# ---------------- model validation ----------------
def test_hierarchy_and_chain(pki):
    body = pki.get("/pki/components/ISS-CA-TLS-01/chain").json()
    assert body["chain_to_root"] == ["ISS-CA-TLS-01", "INT-CA-01", "ROOT-CA-01"]
    assert len(pki.get("/pki/components").json()) == 4
    assert len(pki.get("/pki/components/ROOT-CA-01/trust").json()) == 2


def base(**kw):
    c = {**SAMPLE["components"][0], "component_id": "NEW-1"}
    c.update(kw)
    return c


def test_root_cannot_have_parent(pki):
    assert pki.post("/pki/components", json=base(parent_component_id="ROOT-CA-01")).status_code == 422


def test_non_root_needs_parent(pki):
    assert pki.post("/pki/components", json=base(kind="Issuing CA")).status_code == 422


def test_issuing_ca_cannot_be_parent(pki):
    r = pki.post("/pki/components", json=base(kind="Issuing CA", parent_component_id="ISS-CA-TLS-01"))
    assert r.status_code == 409


def test_unknown_parent_and_duplicate(pki):
    assert pki.post("/pki/components", json=base(kind="Issuing CA", parent_component_id="NOPE")).status_code == 404
    assert pki.post("/pki/components", json={**SAMPLE["components"][0]}).status_code == 409


def test_validity_order_enforced(pki):
    assert pki.post("/pki/components", json=base(not_after="2019-01-01")).status_code == 422


def test_certificate_rules(pki):
    cert = {**SAMPLE["certificates"][0], "serial": "9001"}
    assert pki.post("/pki/certificates", json={**cert, "issuer_component_id": "ROOT-CA-01"}).status_code == 409
    assert pki.post("/pki/certificates", json={**cert, "asset_id": "NOPE"}).status_code == 404
    assert pki.post("/pki/certificates", json={**cert, "status": "Revoked"}).status_code == 422
    assert pki.post("/pki/certificates", json={**cert, "serial": "1001"}).status_code == 409  # duplicate serial


def test_formula_injection_rejected(pki):
    assert pki.post("/pki/components", json=base(name="=cmd()")).status_code == 422


def test_viewer_cannot_write_but_can_read(pki):
    pki.set_roles("pqc-viewer")
    assert pki.post("/pki/components", json=base()).status_code == 403
    assert pki.get("/pki/assessment").status_code == 200


# ---------------- lifecycle assessment ----------------
def test_expiry_findings(pki):
    db = db_session()
    pay = findings(db, subject_id="ISS-CA-TLS-01/1001", rule="cert-expiring")[0]
    assert pay.severity == "High" and "PAY-API-001" in pay.message  # 23 days
    cust = findings(db, subject_id="ISS-CA-TLS-01/1002", rule="cert-expiring")[0]
    assert cust.severity == "Medium"  # 64 days
    assert findings(db, subject_id="ISS-CA-LEGACY-02/2002", rule="cert-expired")[0].severity == "High"
    assert not findings(db, subject_id="ISS-CA-LEGACY-02/2001", rule="cert-expiring")


def test_weak_rsa_and_storage_and_revocation_findings(pki):
    db = db_session()
    assert findings(db, subject_id="ISS-CA-LEGACY-02/2002", rule="weak-rsa")
    assert findings(db, subject_id="ISS-CA-LEGACY-02", rule="ca-key-storage")
    assert findings(db, subject_id="ISS-CA-LEGACY-02", rule="no-revocation")
    assert not findings(db, subject_id="ISS-CA-TLS-01", rule="no-revocation")
    assert not findings(db, subject_id="ROOT-CA-01", rule="root-online")


def test_long_lived_classical_anchor(pki):
    db = db_session()
    f = findings(db, subject_id="ROOT-CA-01", rule="long-lived-classical-anchor")[0]
    assert f.severity == "Medium" and "project planning horizon" in f.message
    assert findings(db, subject_id="INT-CA-01", rule="classical-algorithm")  # valid to 2033 -> Info


def test_certificate_outliving_issuer_flagged(pki):
    cert = {**SAMPLE["certificates"][0], "serial": "9002", "not_after": "2032-01-01"}  # issuer ends 2031
    assert pki.post("/pki/certificates", json=cert).status_code == 201
    assert findings(db_session(), subject_id="ISS-CA-TLS-01/9002", rule="outlives-issuer")


def test_revoked_cert_still_linked(pki):
    cert = {**SAMPLE["certificates"][0], "serial": "9003", "status": "Revoked",
            "revoked_on": "2026-12-01", "revocation_reason": "keyCompromise"}
    pki.post("/pki/certificates", json=cert)
    assert findings(db_session(), subject_id="ISS-CA-TLS-01/9003", rule="revoked-linked")


def test_summary_counts_match_findings(pki):
    result = svc.assess(db_session(), today=TODAY)
    assert sum(result.summary.values()) == len(result.findings)
    assert "project-defined" in result.notes[0]


# ---------------- dependency impact ----------------
def test_dependency_impact(pki):
    comps = {c.component_id: c for c in svc.assess(db_session(), today=TODAY).components}
    assert comps["ISS-CA-TLS-01"].dependent_assets == ["CUST-DB-001", "PAY-API-001"]
    assert comps["INT-CA-01"].descendant_components == 2
    assert comps["ROOT-CA-01"].dependent_assets == ["CUST-DB-001", "DEV-APP-001", "HR-APP-001", "PAY-API-001"]
    assert comps["ROOT-CA-01"].certificates_issued == 0


# ---------------- PQC readiness (evidence-based) ----------------
def record(client, dim, status, evidence=None):
    body = {"dimension": dim, "status": status}
    if evidence:
        body["evidence_reference"] = evidence
    return client.post("/pki/components/ISS-CA-TLS-01/pqc-readiness", json=body)


DIMS = ["pqc_certificate_algorithm", "certificate_profile_format", "ca_signing_capability",
        "client_server_support", "trust_chain_interoperability", "key_storage_hsm_support"]


def overall(db):
    return {c.component_id: c for c in svc.assess(db, today=TODAY).components}["ISS-CA-TLS-01"].pqc_overall


def test_default_is_incomplete_not_ready(pki):
    assert overall(db_session()).startswith("Incomplete: 6 of 6")


def test_validated_requires_evidence(pki):
    assert record(pki, DIMS[0], "Validated").status_code == 422
    assert record(pki, DIMS[0], "Supported - untested").status_code == 422
    assert record(pki, DIMS[0], "Validated", "TEST-REPORT-SYNTHETIC-1").status_code == 201


def test_not_supported_blocks(pki):
    for d in DIMS[:5]:
        record(pki, d, "Validated", "EVID-1")
    record(pki, DIMS[5], "Not supported")
    assert overall(db_session()).startswith("Blocked: key_storage_hsm_support")


def test_all_validated_is_pilot_eligible_never_quantum_safe(pki):
    for d in DIMS:
        record(pki, d, "Validated", "EVID-1")
    text = overall(db_session())
    assert "PILOT" in text and "independent approval" in text and "quantum-safe" not in text.lower()


def test_latest_record_wins(pki):
    record(pki, DIMS[5], "Not supported")
    record(pki, DIMS[5], "Validated", "EVID-2")
    cell = {c.component_id: c for c in svc.assess(db_session(), today=TODAY).components}[
        "ISS-CA-TLS-01"].pqc_readiness[DIMS[5]]
    assert cell.status == "Validated" and cell.evidence_reference == "EVID-2"


# ---------------- audit + helpers ----------------
def test_pki_writes_are_audited_and_chain_valid(pki):
    record(pki, DIMS[0], "Not supported")
    pki.set_roles("pqc-admin")
    actions = {e["action"] for e in pki.get("/audit/events", params={"limit": 500}).json()}
    assert {"pki.component_created", "pki.profile_created", "pki.certificate_registered",
            "pki.trust_added", "pki.pqc_readiness_recorded"} <= actions
    assert pki.get("/audit/verify").json()["valid"] is True


@pytest.mark.parametrize("alg, expected", [
    ("RSA-2048", True), ("ECDSA-P384", True), ("Ed25519", True), ("DH-2048", True),
    ("ML-DSA-65", False), ("SLH-DSA-SHA2-128s", False), ("ML-KEM-768", False), ("AES-256", False),
])
def test_quantum_vulnerable(alg, expected):
    assert svc.quantum_vulnerable(alg) is expected


def test_rsa_bits():
    assert svc.rsa_bits("RSA-1024") == 1024 and svc.rsa_bits("ECDSA-P256") is None
