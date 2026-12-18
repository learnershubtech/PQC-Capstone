import json
import threading

import pytest

from app import pqc_demos as demos
from app import pqc_matrix
from app import pqc_providers as prov
from app import pqc_registry as reg
from app.routes import pqc as pqc_routes

HAVE_OPENSSL = bool(prov.openssl_algorithms())
needs_openssl = pytest.mark.skipif(not HAVE_OPENSSL, reason="OpenSSL with PQC support not available")
needs_both = pytest.mark.skipif(
    not ("ML-DSA-65" in prov.cryptography_algorithms() and "ML-DSA-65" in prov.openssl_algorithms()),
    reason="needs cryptography and OpenSSL PQC",
)


# ---------------- registry ----------------
def test_registry_shape():
    assert len(reg.REGISTRY) == 18 and len({a.name for a in reg.REGISTRY}) == 18
    assert {a.standard for a in reg.REGISTRY} == {"FIPS 203", "FIPS 204", "FIPS 205"}
    assert all(a.family == "KEM" for a in reg.REGISTRY if a.algorithm == "ML-KEM")
    assert all(a.family == "Signature" for a in reg.REGISTRY if a.algorithm != "ML-KEM")


def test_profile_mapping_matches_policy():
    assert reg.profiles_allowing("ML-KEM-768") == ["B", "C"]
    assert reg.profiles_allowing("ML-DSA-65") == ["B"]
    assert reg.profiles_allowing("SLH-DSA-SHA2-128s") == ["C"]
    assert reg.profiles_allowing("ML-KEM-512") == [] and reg.profiles_allowing("ML-DSA-87") == []


@pytest.mark.parametrize("name", [a.name for a in reg.REGISTRY])
def test_registry_sizes_match_real_implementations(name):
    """Every FIPS size in the registry is checked against actual library output."""
    if not prov.providers_for(name):
        pytest.skip(f"no provider for {name}")
    result = demos.run_demo(name)
    failed = [c for c in result.checks if not c.passed]
    assert result.ok, failed
    assert result.sizes["public_key"] == reg.get(name).public_key_bytes


# ---------------- providers and demos ----------------
def test_provider_report_is_honest():
    by_id = {p["id"]: p for p in prov.provider_report()}
    assert set(by_id) == {"cryptography", "openssl-cli", "liboqs"}
    assert by_id["liboqs"]["used"] is False and by_id["liboqs"]["verified_algorithms"] == []
    assert "ML-KEM-768" in by_id["cryptography"]["verified_algorithms"]
    assert "SLH-DSA-SHA2-128f" not in by_id["cryptography"]["verified_algorithms"]  # not claimed


def test_unknown_algorithm_and_wrong_provider_rejected():
    with pytest.raises(demos.DemoUnavailable):
        demos.run_demo("ML-KEM-9999")
    with pytest.raises(demos.DemoUnavailable):
        demos.run_demo("ML-KEM-768", provider="liboqs")


def test_demo_never_returns_key_material():
    data = demos.run_demo("ML-KEM-768").as_dict()
    assert set(data["sizes"]) == {"public_key", "ciphertext", "shared_secret"}  # sizes only, never values

    def strings(node):
        if isinstance(node, dict):
            for v in node.values():
                yield from strings(v)
        elif isinstance(node, list):
            for v in node:
                yield from strings(v)
        elif isinstance(node, str):
            yield node

    assert all(len(s) < 200 for s in strings(data))  # no encoded key/secret blobs
    assert not any(isinstance(v, (bytes, bytearray)) for v in json.loads(json.dumps(data)).values())
    assert demos.run_demo("ML-DSA-65").evidence_level.startswith("library-level demonstration")


def test_der_spki_parser():
    # SEQ{ SEQ{ OID 2.16... (11 bytes) } BIT STRING(33 bytes: 0x00 + 32 raw) }
    alg = bytes.fromhex("300b06096086480165030403 14".replace(" ", ""))
    bitstring = bytes([0x03, 33, 0x00]) + b"\x01" * 32
    body = alg + bitstring
    assert prov.der_spki_raw_key_length(bytes([0x30, len(body)]) + body) == 32


@needs_both
@pytest.mark.parametrize("name", ["ML-KEM-768", "ML-DSA-65"])
def test_cross_check_between_front_ends(name):
    result = demos.cross_check(name)
    assert result["ok"], result
    assert "SAME OpenSSL code base" in result["evidence_level"] and "independent" in result["caveat"].lower()


@needs_openssl
@pytest.mark.parametrize("kex, cert", [("X25519MLKEM768", "EC-P256"), ("X25519", "ML-DSA-65")])
def test_real_tls_handshake(kex, cert):
    r = demos.tls_check(kex, cert)
    assert r["ok"], r
    assert r["negotiated_protocol"] == "TLSv1.3" and r["negotiated_group"] == kex
    if cert.startswith("ML-DSA"):
        assert r["peer_signature_type"] == "mldsa65" and r["certificate_pem_bytes"] > 5000  # PQC certs are big


def test_tls_check_rejects_unknown_parameters():
    with pytest.raises(demos.DemoUnavailable):
        demos.tls_check("rot13", "EC-P256")


# ---------------- interoperability matrix ----------------
def test_matrix_does_not_overclaim():
    matrix = pqc_matrix.build()
    for fam in matrix["families"]:
        by_level = {lv["level"].split(".")[0]: lv for lv in fam["levels"]}
        for n in ("5", "7", "8", "9", "10"):  # independent impl, PKI, HSM, clients, production
            assert by_level[n]["status"] != pqc_matrix.VERIFIED, (fam["algorithm_family"], n)
    slh = next(f for f in matrix["families"] if f["algorithm_family"] == "SLH-DSA")
    assert next(lv for lv in slh["levels"] if lv["level"].startswith("6."))["status"] == pqc_matrix.NOT_VERIFIED


# ---------------- API ----------------
def test_read_endpoints_open_to_viewer(client):
    client.set_roles("pqc-viewer")
    reg_body = client.get("/pqc/registry").json()
    assert len(reg_body["algorithms"]) == 18 and "not an approval" in reg_body["note"]
    assert len(client.get("/pqc/registry", params={"algorithm": "ML-KEM"}).json()["algorithms"]) == 3
    assert client.get("/pqc/registry", params={"algorithm": "RSA"}).status_code == 422
    assert client.get("/pqc/providers").status_code == 200
    assert client.get("/pqc/interoperability").status_code == 200


def test_runs_require_analyst(client):
    client.set_roles("pqc-viewer")
    assert client.post("/pqc/demo", json={"algorithm": "ML-KEM-768"}).status_code == 403
    assert client.post("/pqc/benchmark", json={"algorithms": ["ML-KEM-768"]}).status_code == 403


def test_demo_api_runs_and_is_audited(client):
    r = client.post("/pqc/demo", json={"algorithm": "ML-DSA-65"})
    assert r.status_code == 200 and r.json()["ok"] and r.json()["provider"] == "cryptography"
    client.set_roles("pqc-admin")
    ev = client.get("/audit/events", params={"action": "pqc.demo_run"}).json()
    assert len(ev) == 1 and "ML-DSA-65" in ev[0]["entity_id"]
    assert client.get("/audit/verify").json()["valid"] is True


def test_demo_api_validation(client):
    assert client.post("/pqc/demo", json={"algorithm": "RSA-2048"}).status_code == 422
    assert client.post("/pqc/demo", json={"algorithm": "ML-KEM-768", "provider": "evil"}).status_code == 422
    assert client.post("/pqc/demo", json={"algorithm": "ML-KEM-768", "extra": 1}).status_code == 422


def test_library_check_only_for_ml_families(client):
    assert client.post("/pqc/interoperability/library-check",
                       json={"algorithm": "SLH-DSA-SHA2-128f"}).status_code == 422


def test_busy_lock_returns_429(client):
    assert pqc_routes._busy.acquire(blocking=False)
    try:
        assert client.post("/pqc/demo", json={"algorithm": "ML-KEM-768"}).status_code == 429
    finally:
        pqc_routes._busy.release()


def test_benchmark_api_bounds_and_output(client):
    assert client.post("/pqc/benchmark", json={"algorithms": ["ML-KEM-768"], "iterations": 51}).status_code == 422
    assert client.post("/pqc/benchmark", json={"algorithms": []}).status_code == 422
    r = client.post("/pqc/benchmark", json={"algorithms": ["ML-KEM-768", "ML-DSA-65"], "iterations": 3,
                                            "include_classical": True})
    assert r.status_code == 200
    body = r.json()
    names = [x["algorithm"] for x in body["results"]]
    assert names[:2] == ["ML-KEM-768", "ML-DSA-65"] and "RSA-2048" in names
    assert "Not suitable for capacity planning" in body["disclaimer"]
    ml = body["results"][1]
    assert ml["sizes_bytes"]["signature"] > 10 * 71  # PQC signature vastly larger than ECDSA-P256's ~71 bytes
    assert set(ml["timings_ms"]["sign"]) == {"median", "mean", "min", "max"}


@needs_openssl
def test_benchmark_clamps_subprocess_iterations(client):
    r = client.post("/pqc/benchmark", json={"algorithms": ["SLH-DSA-SHA2-128f"], "iterations": 40})
    result = r.json()["results"][0]
    assert result["iterations"] == 5 and result["includes_process_spawn_overhead"] is True


def test_exclusive_lock_refuses_overlapping_runs():
    """One long run holds the lock; an overlapping run is refused with 429, not queued or crashed."""
    from fastapi import HTTPException

    started, release, outcome = threading.Event(), threading.Event(), {}

    def slow():
        started.set()
        release.wait(5)
        return "done"

    first = threading.Thread(target=lambda: outcome.setdefault("first", pqc_routes._exclusive(slow)))
    first.start()
    assert started.wait(5)
    with pytest.raises(HTTPException) as exc:
        pqc_routes._exclusive(lambda: "never")
    assert exc.value.status_code == 429
    release.set()
    first.join(5)
    assert outcome["first"] == "done"
    assert pqc_routes._exclusive(lambda: "again") == "again"  # lock released afterwards
