"""Exercises REAL token validation with a locally generated RSA key (test key only).

These tests prove our validation logic (signature, issuer, audience, expiry, algorithm,
roles). They do NOT prove a live Keycloak server is configured correctly - see
docs/keycloak.md for the manual end-to-end check.
"""
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app import auth

ISSUER = "http://localhost:8080/realms/pqc-capstone"
AUDIENCE = "pqc-api"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    settings = auth.AuthSettings(ISSUER, AUDIENCE, "http://unused/certs")
    from app.main import app

    app.dependency_overrides[auth.get_auth_settings] = lambda: settings
    monkeypatch.setattr(auth, "_signing_key", lambda token, s: KEY.public_key())
    yield


def token(roles=("pqc-viewer",), key=KEY, **overrides):
    claims = {
        "iss": ISSUER, "aud": AUDIENCE, "sub": "u1", "preferred_username": "alice",
        "exp": int(time.time()) + 300, "realm_access": {"roles": list(roles)},
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


def get(client, tok=None, path="/assets"):
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    return client.get(path, headers=headers)


def test_health_is_public(raw_client):
    assert raw_client.get("/health").status_code == 200


def test_missing_token_is_401(raw_client):
    r = get(raw_client)
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"


def test_valid_viewer_can_read(raw_client):
    assert get(raw_client, token()).status_code == 200


def test_expired_token_rejected(raw_client):
    assert get(raw_client, token(exp=int(time.time()) - 10)).status_code == 401


def test_wrong_audience_rejected(raw_client):
    assert get(raw_client, token(aud="other-api")).status_code == 401


def test_wrong_issuer_rejected(raw_client):
    assert get(raw_client, token(iss="http://evil/realms/x")).status_code == 401


def test_token_signed_by_unknown_key_rejected(raw_client):
    assert get(raw_client, token(key=OTHER_KEY)).status_code == 401


def test_hs256_and_none_algorithms_rejected(raw_client):
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "u", "exp": int(time.time()) + 300}
    hs = jwt.encode(claims, "secret-secret-secret-secret-secret-1234", algorithm="HS256")
    assert get(raw_client, hs).status_code == 401
    assert get(raw_client, jwt.encode(claims, None, algorithm="none")).status_code == 401


def test_viewer_cannot_write_analyst_can(raw_client):
    body = {"asset_id": "A-1", "application": "App", "environment": "Test", "owner": "QA",
            "protocol": "TLS 1.3", "key_establishment": "ECDHE", "signature_algorithm": "ECDSA",
            "data_lifetime": 1, "sensitivity": 1, "exposure": 1, "crypto_criticality": 1,
            "migration_complexity": 1}
    viewer = {"Authorization": f"Bearer {token(('pqc-viewer',))}"}
    analyst = {"Authorization": f"Bearer {token(('pqc-analyst',))}"}
    assert raw_client.post("/assets", json=body, headers=viewer).status_code == 403
    assert raw_client.post("/assets", json=body, headers=analyst).status_code == 201


def test_token_without_known_role_is_forbidden(raw_client):
    assert get(raw_client, token(roles=("offline_access",))).status_code == 403


def test_unconfigured_auth_fails_closed(raw_client):
    from app.main import app

    app.dependency_overrides[auth.get_auth_settings] = lambda: auth.AuthSettings(None, None, None)
    assert get(raw_client, token()).status_code == 503
