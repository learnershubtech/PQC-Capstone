import json
from pathlib import Path

from app.database import get_db
from app.main import app

DATA = Path(__file__).parent.parent / "data"


_OPEN: list = []


def db_session():
    """A session on the test database; closed automatically after the test (see conftest)."""
    session = next(app.dependency_overrides[get_db]())
    _OPEN.append(session)
    return session


def close_sessions():
    while _OPEN:
        _OPEN.pop().close()


def load_assets(client):
    csv = (DATA / "sample_assets.csv").read_bytes()
    assert client.post("/assets/import", files={"file": ("a.csv", csv, "text/csv")}).status_code == 200


def load_pki(client):
    sample = json.loads((DATA / "sample_pki.json").read_text())
    for c in sample["components"]:
        assert client.post("/pki/components", json=c).status_code == 201
    for p in sample["profiles"]:
        assert client.post("/pki/profiles", json=p).status_code == 201
    for c in sample["certificates"]:
        assert client.post("/pki/certificates", json=c).status_code == 201


def as_user(client, name, *roles):
    client.set_user(name)
    client.set_roles(*roles)


def seed_knowledge(client):
    as_user(client, "admin-seed", "pqc-admin")
    r = client.post("/ai/knowledge/seed")
    assert r.status_code == 200, r.text
    return r.json()
