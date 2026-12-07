import os
import tempfile

os.environ["CENTER_DATA"] = tempfile.mkdtemp(prefix="adcc-tests-")
os.environ["CENTER_ADMIN_PASSWORD"] = "integration-password-2026"
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from center.db import DB, Document, Event, Flag, Metric, Run, Session, User, Version
from center.main import app, login_attempts, login_ip_attempts

pytest_plugins = ["test_network", "test_ssh", "test_fleet"]


@pytest.fixture
def client():
    with TestClient(app) as c:
        with DB.begin() as db:
            for model in (Document, Flag, Run, Metric, Event, Version, Session):
                db.execute(delete(model))
            db.execute(delete(User).where(User.name != "captain"))
        login_attempts.clear()
        login_ip_attempts.clear()
        from center.network import gate

        gate.calls.clear()
        gate.api_calls.clear()
        c.headers["X-Center-Request"] = "1"
        yield c


@pytest.fixture
def captain(client):
    r = client.post("/api/login", json={"name": "captain", "password": os.environ["CENTER_ADMIN_PASSWORD"]})
    assert r.status_code == 200, r.text
    return client
