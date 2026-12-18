import base64
import os

import pytest
from helpers import db_session, load_assets
from sqlalchemy import text

from app import encryption as enc
from app import maintenance


def key():
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


@pytest.fixture()
def keyed(monkeypatch):
    k = key()
    monkeypatch.setenv("PQC_DATA_KEY", k)
    return k


def raw(client, sql):
    return db_session().execute(text(sql)).scalars().all()


# ---------------- primitive ----------------
def test_round_trip_and_format(keyed):
    c = enc.encrypt("secret dependency note", "assets.dependencies")
    assert c.startswith("enc1:k1:") and "secret" not in c
    assert enc.decrypt(c, "assets.dependencies") == "secret dependency note"


def test_nonce_is_random_so_equal_plaintexts_differ(keyed):
    assert enc.encrypt("same", "x.y") != enc.encrypt("same", "x.y")


def test_unicode_round_trip(keyed):
    s = "Zahlungsverkehr \u2013 \u652f\u4ed8 \U0001f510"
    assert enc.decrypt(enc.encrypt(s, "x.y"), "x.y") == s


def test_no_key_means_plaintext_and_legacy_rows_stay_readable(monkeypatch):
    monkeypatch.delenv("PQC_DATA_KEY", raising=False)
    assert enc.encrypt("plain", "x.y") == "plain"
    assert enc.decrypt("legacy plaintext", "x.y") == "legacy plaintext"
    assert enc.status()["field_level_encryption"] == "disabled"


def test_required_without_key_fails_closed(monkeypatch):
    monkeypatch.delenv("PQC_DATA_KEY", raising=False)
    monkeypatch.setenv("PQC_ENCRYPTION_REQUIRED", "true")
    with pytest.raises(enc.EncryptionError):
        enc.encrypt("x", "a.b")
    with pytest.raises(enc.EncryptionError):
        enc.startup_check()


def test_wrong_key_fails_not_garbage(monkeypatch, keyed):
    c = enc.encrypt("hello", "a.b")
    monkeypatch.setenv("PQC_DATA_KEY", key())
    with pytest.raises(enc.EncryptionError, match="wrong key"):
        enc.decrypt(c, "a.b")


def test_tampering_is_detected(keyed):
    c = enc.encrypt("hello world", "a.b")
    head, payload = c.rsplit(":", 1)
    blob = bytearray(base64.urlsafe_b64decode(payload))
    blob[-1] ^= 1
    with pytest.raises(enc.EncryptionError):
        enc.decrypt(f"{head}:{base64.urlsafe_b64encode(bytes(blob)).decode()}", "a.b")


def test_ciphertext_cannot_be_moved_to_another_column(keyed):
    c = enc.encrypt("hello", "evidence.description")
    with pytest.raises(enc.EncryptionError):
        enc.decrypt(c, "assets.dependencies")


@pytest.mark.parametrize("bad", ["not-base64!!", base64.urlsafe_b64encode(b"short").decode()])
def test_invalid_keys_rejected(monkeypatch, bad):
    monkeypatch.setenv("PQC_DATA_KEY", bad)
    with pytest.raises(enc.EncryptionError):
        enc.keyring()


def test_malformed_ciphertext_and_unknown_key_id(keyed):
    with pytest.raises(enc.EncryptionError):
        enc.decrypt("enc1:onlytwo", "a.b")
    with pytest.raises(enc.EncryptionError, match="no key available"):
        enc.decrypt("enc1:ghost:AAAA", "a.b")


def test_rotation_keeps_old_rows_readable_and_new_writes_use_new_key(monkeypatch):
    old, new = key(), key()
    monkeypatch.setenv("PQC_DATA_KEYS", f"old:{old}")
    c_old = enc.encrypt("v1", "a.b")
    monkeypatch.setenv("PQC_DATA_KEYS", f"new:{new},old:{old}")
    assert enc.decrypt(c_old, "a.b") == "v1"
    assert enc.encrypt("v2", "a.b").startswith("enc1:new:")
    monkeypatch.setenv("PQC_DATA_KEYS", f"new:{new}")  # old key removed -> old rows unreadable (fail closed)
    with pytest.raises(enc.EncryptionError):
        enc.decrypt(c_old, "a.b")


def test_bad_keyring_syntax_and_duplicates(monkeypatch):
    k = key()
    monkeypatch.setenv("PQC_DATA_KEYS", k)
    with pytest.raises(enc.EncryptionError):
        enc.keyring()
    monkeypatch.setenv("PQC_DATA_KEYS", f"a:{k},a:{k}")
    with pytest.raises(enc.EncryptionError, match="duplicate"):
        enc.keyring()


# ---------------- in the database ----------------
def test_sensitive_columns_are_ciphertext_in_the_database_but_plain_through_the_api(client, keyed):
    body = {"asset_id": "E-1", "application": "Enc App", "environment": "Test", "owner": "Sec", "protocol": "TLS 1.3",
            "key_establishment": "ECDHE", "signature_algorithm": "ECDSA", "dependencies": "Calls the SECRET-LEDGER",
            "data_lifetime": 50, "sensitivity": 50, "exposure": 50, "crypto_criticality": 50, "migration_complexity": 50}
    assert client.post("/assets", json=body).status_code == 201
    client.post("/assets/E-1/evidence", json={"reference": "TICKET-1 scan", "description": "weak cipher found on host"})
    stored_dep = raw(client, "SELECT dependencies FROM assets")[0]
    stored_desc = raw(client, "SELECT description FROM evidence")[0]
    assert stored_dep.startswith("enc1:") and "SECRET-LEDGER" not in stored_dep
    assert stored_desc.startswith("enc1:") and "weak cipher" not in stored_desc
    assert client.get("/assets/E-1").json()["dependencies"] == "Calls the SECRET-LEDGER"
    assert client.get("/assets/E-1/evidence").json()[0]["description"] == "weak cipher found on host"
    assert raw(client, "SELECT application FROM assets")[0] == "Enc App"  # filterable fields stay readable


def test_ai_recommendation_and_knowledge_are_encrypted(client, keyed):
    from helpers import seed_knowledge
    load_assets(client)
    seed_knowledge(client)
    client.set_user("alice")
    client.set_roles("pqc-analyst")
    rec = client.post("/ai/assess/PAY-API-001", json={}).json()
    assert rec["content"]["facts"]  # readable through the API
    stored = raw(client, "SELECT content_json FROM ai_recommendations")[0]
    assert stored.startswith("enc1:") and "PAY-API-001" not in stored
    chunk = raw(client, "SELECT text FROM knowledge_chunks LIMIT 1")[0]
    assert chunk.startswith("enc1:")
    hits = client.get("/ai/knowledge/search", params={"q": "ML-KEM key encapsulation"}).json()["passages"]
    assert hits  # retrieval works over decrypted chunks


def test_reencrypt_migrates_plaintext_rows_and_is_audited(client, monkeypatch):
    monkeypatch.delenv("PQC_DATA_KEY", raising=False)
    load_assets(client)
    client.post("/assets/PAY-API-001/evidence", json={"reference": "TICKET-9 export", "description": "plaintext evidence"})
    assert raw(client, "SELECT description FROM evidence")[0] == "plaintext evidence"
    monkeypatch.setenv("PQC_DATA_KEY", key())
    counts = maintenance.reencrypt_all(db_session(), actor="ops")
    assert counts["evidence"] == 1 and counts["assets"] == 4
    assert raw(client, "SELECT description FROM evidence")[0].startswith("enc1:")
    assert client.get("/assets/PAY-API-001/evidence").json()[0]["description"] == "plaintext evidence"
    assert maintenance.reencrypt_all(db_session(), actor="ops")["evidence"] == 1  # idempotent
    client.set_roles("pqc-admin")
    assert client.get("/audit/verify").json()["valid"] is True
    assert client.get("/audit/events", params={"action": "maintenance.reencrypt"}).json()


def test_rotation_via_reencrypt(client, monkeypatch):
    old, new = key(), key()
    monkeypatch.setenv("PQC_DATA_KEYS", f"old:{old}")
    load_assets(client)
    client.post("/assets/PAY-API-001/evidence", json={"reference": "TICKET-2 scan", "description": "rotate me"})
    assert raw(client, "SELECT description FROM evidence")[0].startswith("enc1:old:")
    monkeypatch.setenv("PQC_DATA_KEYS", f"new:{new},old:{old}")
    maintenance.reencrypt_all(db_session(), actor="ops")
    assert raw(client, "SELECT description FROM evidence")[0].startswith("enc1:new:")
    monkeypatch.setenv("PQC_DATA_KEYS", f"new:{new}")  # old key can now be retired
    assert client.get("/assets/PAY-API-001/evidence").json()[0]["description"] == "rotate me"


def test_dashboard_reports_encryption_status(client, monkeypatch):
    monkeypatch.delenv("PQC_DATA_KEY", raising=False)
    d = client.get("/portfolio/dashboard").json()
    assert d["governance"]["encryption_at_rest"]["field_level_encryption"] == "disabled"
    assert any("NOT enabled" in c for c in d["caveats"])
    monkeypatch.setenv("PQC_DATA_KEY", key())
    d = client.get("/portfolio/dashboard").json()
    assert d["governance"]["encryption_at_rest"]["active_key_id"] == "k1"
    assert not any("NOT enabled" in c for c in d["caveats"])
    assert "key" not in str(d["governance"]["encryption_at_rest"]).replace("active_key_id", "").replace("keys_loaded", "")
