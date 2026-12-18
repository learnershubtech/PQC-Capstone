import pytest
from helpers import as_user, db_session, load_assets

from app import dependency_service as deps

SCN = {"application": "App", "environment": "Production", "owner": "Team", "protocol": "TLS 1.3",
       "key_establishment": "ECDHE", "signature_algorithm": "ECDSA", "data_lifetime": 50, "sensitivity": 50,
       "exposure": 50, "crypto_criticality": 50, "migration_complexity": 50}


def asset(client, aid):
    assert client.post("/assets", json={**SCN, "asset_id": aid}).status_code == 201


def edge(client, a, b, kind="calls"):
    return client.post(f"/assets/{a}/dependencies", json={"depends_on": b, "kind": kind})


@pytest.fixture()
def chain(client):
    """web -> api -> db, web -> idp ; partner is third-party for api"""
    for a in ("WEB", "API", "DB", "IDP", "PARTNER"):
        asset(client, a)
    assert edge(client, "WEB", "API").status_code == 201
    assert edge(client, "API", "DB", "stores-data-in").status_code == 201
    assert edge(client, "WEB", "IDP", "authenticates-with").status_code == 201
    assert edge(client, "API", "PARTNER", "third-party").status_code == 201
    return client


def test_transitive_impact_with_depth_and_path(chain):
    imp = chain.get("/assets/DB/impact").json()
    assert [(d["asset_id"], d["depth"]) for d in imp["dependents"]] == [("API", 1), ("WEB", 2)]
    assert next(d for d in imp["dependents"] if d["asset_id"] == "WEB")["path"] == ["WEB", "API", "DB"]
    assert imp["dependencies"] == []
    assert "invisible" in imp["note"]


def test_dependencies_direction_and_third_party(chain):
    imp = chain.get("/assets/WEB/impact").json()
    assert {d["asset_id"] for d in imp["dependencies"]} == {"API", "DB", "IDP", "PARTNER"}
    assert imp["third_party_dependencies"] == ["PARTNER"]
    assert imp["dependents"] == []
    d = chain.get("/assets/API/dependencies").json()
    assert {x["asset_id"] for x in d["depends_on"]} == {"DB", "PARTNER"} and d["depended_on_by"] == [{"asset_id": "WEB", "kind": "calls"}]


def test_validation(chain):
    assert edge(chain, "WEB", "WEB").status_code == 409
    assert edge(chain, "WEB", "API").status_code == 409  # duplicate
    assert edge(chain, "WEB", "NOPE").status_code == 404
    assert edge(chain, "NOPE", "WEB").status_code == 404
    assert chain.post("/assets/WEB/dependencies", json={"depends_on": "DB", "kind": "friend"}).status_code == 422
    assert chain.post("/assets/WEB/dependencies", json={"depends_on": "DB", "kind": "calls", "note": "=cmd()"}).status_code == 422
    assert chain.post("/assets/WEB/dependencies", json={"depends_on": "DB", "kind": "calls", "extra": 1}).status_code == 422
    assert edge(chain, "WEB", "DB").status_code == 201  # a different pair is fine


def test_cycles_are_detected_and_do_not_hang(chain):
    edge(chain, "DB", "WEB")  # DB -> WEB closes WEB -> API -> DB -> WEB
    g = chain.get("/dependencies/graph").json()
    assert g["circular_dependencies"] == [["API", "DB", "WEB"]]
    imp = chain.get("/assets/WEB/impact").json()
    assert {d["asset_id"] for d in imp["dependents"]} == {"API", "DB"}  # terminates, start node excluded


def test_graph_summary_and_mermaid(chain):
    g = chain.get("/dependencies/graph").json()
    assert len(g["edges"]) == 4 and g["circular_dependencies"] == []
    top = g["most_depended_on"]  # DB and PARTNER each have API and WEB as dependents; ties sort by asset id
    assert top[:2] == [{"asset_id": "DB", "transitive_dependents": 2}, {"asset_id": "PARTNER", "transitive_dependents": 2}]
    assert {"asset_id": "API", "transitive_dependents": 1} in top
    m = chain.get("/dependencies/graph", params={"format": "mermaid"})
    assert m.text.startswith("flowchart LR") and "-->|third-party|" in m.text and '["WEB"]' in m.text


def test_remove_edge_is_audited(chain):
    assert chain.delete("/assets/WEB/dependencies", params={"depends_on": "IDP", "kind": "authenticates-with"}).status_code == 204
    assert chain.delete("/assets/WEB/dependencies", params={"depends_on": "IDP", "kind": "authenticates-with"}).status_code == 404
    chain.set_roles("pqc-admin")
    actions = [e["action"] for e in chain.get("/audit/events", params={"limit": 500}).json()]
    assert actions.count("dependency.added") == 4 and "dependency.removed" in actions
    assert chain.get("/audit/verify").json()["valid"] is True


def test_roles(chain):
    chain.set_roles("pqc-viewer")
    assert chain.get("/dependencies/graph").status_code == 200
    assert edge(chain, "DB", "IDP").status_code == 403
    assert chain.delete("/assets/WEB/dependencies", params={"depends_on": "API", "kind": "calls"}).status_code == 403


def test_unknown_asset_404s(client):
    assert client.get("/assets/NOPE/impact").status_code == 404
    assert client.get("/assets/NOPE/dependencies").status_code == 404


def test_cycles_function_handles_larger_graph():
    edges = [(f"N{i}", f"N{i + 1}", "calls") for i in range(2000)]  # long chain: no recursion limit problems
    assert deps.cycles(edges) == []
    assert deps.cycles(edges + [("N2000", "N0", "calls")])[0][0] == "N0"


# ---------------- integration ----------------
def test_ai_fact_base_uses_the_graph_and_adding_an_edge_stales_a_recommendation(client):
    from helpers import seed_knowledge
    load_assets(client)
    seed_knowledge(client)
    as_user(client, "alice", "pqc-analyst")
    first = client.post("/ai/assess/PAY-API-001", json={}).json()
    assert any(m["id"] == "ME-dependencies" for m in first["content"]["missing_evidence"])
    asset(client, "GW-1")
    assert edge(client, "GW-1", "PAY-API-001").status_code == 201
    second = client.post("/ai/assess/PAY-API-001", json={}).json()
    assert second["guardrails"]["passed"] is True
    facts = [f for f in second["content"]["facts"] if f["source"] == "dependency-graph:PAY-API-001"]
    assert facts and "GW-1" in facts[0]["statement"]
    assert "ME-dependencies" not in {m["id"] for m in second["content"]["missing_evidence"]}
    assert "GW-1" in second["content"]["narrative"]["dependency_impact"]
    as_user(client, "bob", "pqc-admin")
    r = client.post(f"/ai/recommendations/{first['rec_id']}/decision", json={"approve": True, "note": "reviewed old draft"})
    assert r.status_code == 409 and "facts changed" in r.json()["detail"]


def test_dashboard_and_roadmap_show_dependencies(client):
    load_assets(client)
    client.post("/risk/assess")
    asset(client, "GW-1")
    edge(client, "GW-1", "PAY-API-001")
    edge(client, "PAY-API-001", "CUST-DB-001", "stores-data-in")
    d = client.get("/portfolio/dashboard").json()["dependencies"]
    assert d["recorded_edges"] == 2 and d["most_depended_on"][0]["asset_id"] == "CUST-DB-001"
    assert d["most_depended_on"][0]["transitive_dependents"] == 2
    road = client.get("/portfolio/roadmap").json()
    entries = {a["asset_id"]: a for w in road["waves"] for a in w["assets"]}
    assert entries["CUST-DB-001"]["transitive_dependents"] == 2 and entries["DEV-APP-001"]["transitive_dependents"] == 0


def test_empty_graph_is_reported_as_not_recorded(client):
    d = client.get("/portfolio/dashboard").json()["dependencies"]
    assert d["recorded_edges"] == 0 and "not recorded" in d["note"]


def test_db_session_helper_available():
    assert callable(db_session)
