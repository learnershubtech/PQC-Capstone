import pytest

from app import policy_engine as pe


def ev(**kw):
    base = dict(profile_id="B", environment="Test", key_establishment="ML-KEM-768",
                signature_algorithm="ML-DSA-65")
    base.update(kw)
    return pe.evaluate(**base)


def test_profile_a_allows_classical_everywhere():
    d = ev(profile_id="A", environment="Production", key_establishment="ECDHE", signature_algorithm="ECDSA")
    assert d.allowed and "inventory entry" in d.required_evidence


def test_profile_b_allows_pilot_algorithms_in_test_only():
    assert ev().allowed
    d = ev(environment="Production")
    assert not d.allowed
    assert any("production PQC is disabled" in r for r in d.reasons)


def test_production_pqc_requires_enablement_AND_profile_environment():
    # Even when production PQC is enabled, profile B itself does not list Production.
    d = ev(environment="Production", production_pqc_enabled=True)
    assert not d.allowed and any("environment 'Production' is not permitted" in r for r in d.reasons)


def test_wrong_algorithm_for_profile_denied():
    assert not ev(key_establishment="ML-KEM-1024").allowed
    assert not ev(signature_algorithm="SLH-DSA").allowed  # SLH-DSA belongs to profile C


def test_profile_c_prefix_match():
    assert ev(profile_id="C", signature_algorithm="SLH-DSA-SHA2-128s").allowed
    assert not ev(profile_id="C", signature_algorithm="SLH-DSAX").allowed


def test_explicit_selection_required():
    d = ev(key_establishment=None)
    assert not d.allowed and any("explicitly" in r for r in d.reasons)


def test_downgrade_denied():
    d = ev(profile_id="A", environment="Test", key_establishment="ECDHE", signature_algorithm="ECDSA",
           current_key_establishment="ML-KEM-768")
    assert not d.allowed and any("downgrade" in r for r in d.reasons)


def test_unknown_profile_fails_closed():
    d = ev(profile_id="Z")
    assert not d.allowed and "fail closed" in d.reasons[0]


def test_internal_error_fails_closed():
    d = pe.evaluate(profile_id="A", environment="Test", key_establishment="ECDHE",
                    signature_algorithm="ECDSA", profiles={"A": {"broken": True}})
    assert not d.allowed and "fail closed" in d.reasons[0]


# ---- API ----
BODY = {"profile": "B", "environment": "Test", "key_establishment": "ML-KEM-768",
        "signature_algorithm": "ML-DSA-65", "asset_id": "T-1"}


def test_evaluate_api_audits_every_decision(client):
    allowed = client.post("/policy/evaluate", json=BODY).json()
    denied = client.post("/policy/evaluate", json={**BODY, "environment": "Production"}).json()
    assert allowed["allowed"] and not denied["allowed"] and denied["audit_seq"] == 2
    client.set_roles("pqc-admin")
    events = client.get("/audit/events", params={"action": "policy.decision"}).json()
    assert len(events) == 2 and '"allowed":false' in events[0]["details_json"]


def test_unknown_profile_via_api_is_denied_not_error(client):
    r = client.post("/policy/evaluate", json={**BODY, "profile": "Z"})
    assert r.status_code == 200 and r.json()["allowed"] is False


def test_production_pqc_default_disabled_and_change_is_admin_audited(client):
    assert client.get("/policy/profiles").json()["production_pqc_enabled"] is False
    change = {"enabled": True, "approval_reference": "CAB-2026-0042"}
    assert client.put("/policy/production-pqc", json=change).status_code == 403  # analyst
    client.set_roles("pqc-admin")
    assert client.put("/policy/production-pqc", json=change).status_code == 200
    assert client.get("/policy/profiles").json()["production_pqc_enabled"] is True
    ev_ = client.get("/audit/events", params={"action": "policy.production_pqc_changed"}).json()[0]
    assert "CAB-2026-0042" in ev_["details_json"] and ev_["actor"] == "test-user"


def test_enabling_requires_approval_reference(client):
    client.set_roles("pqc-admin")
    assert client.put("/policy/production-pqc", json={"enabled": True}).status_code == 422
