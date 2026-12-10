import os
import sys
import tempfile
from pathlib import Path

import pytest

# Testovi koriste privremenu bazu i vlastiti tajni ključ.
# Postavlja se PRIJE importa aplikacije, jer app.main pri importu kreira bazu.
os.environ.setdefault("DB_PATH", str(Path(tempfile.mkdtemp()) / "test.db"))
os.environ.setdefault("JWT_SECRET", "test-only-secret-not-for-production")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.db import init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_db():
    init_db()
    yield


@pytest.fixture
def client():
    return TestClient(app, raise_server_exceptions=False)


def token_for(client, username, password):
    r = client.post("/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def alice_headers(client):
    return {"Authorization": f"Bearer {token_for(client, 'alice', 'alice123')}"}
