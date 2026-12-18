import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import ANALYST, Principal, get_current_principal
from app.database import Base, get_db
from app.main import app
from app.security import limiter


def make_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return engine


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture()
def raw_client():
    """In-memory DB, REAL authentication (no principal override). Used by auth tests."""
    test_engine = make_engine()
    Session = sessionmaker(bind=test_engine, autoflush=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    yield TestClient(app)
    app.dependency_overrides.clear()
    from helpers import close_sessions
    close_sessions()  # sessions opened via helpers.db_session()
    test_engine.dispose()


@pytest.fixture()
def client(raw_client):
    """Authenticated as an analyst by default; change with `client.set_roles(...)`."""
    state = {"roles": frozenset({ANALYST}), "user": "test-user"}
    app.dependency_overrides[get_current_principal] = lambda: Principal(
        "sub-" + state["user"], state["user"], state["roles"])
    raw_client.set_roles = lambda *roles: state.update(roles=frozenset(roles))
    raw_client.set_user = lambda name: state.update(user=name)
    return raw_client
