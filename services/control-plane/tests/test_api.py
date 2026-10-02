from contextlib import contextmanager
from uuid import UUID

from fastapi.testclient import TestClient

from sentinelmesh import api
from sentinelmesh.config import Settings, get_settings
from sentinelmesh.db import session_dependency
from sentinelmesh.repository import IngestResult


TOKEN = "collector-token-with-24-characters"


class DummySession:
    @contextmanager
    def begin(self):
        yield self


def observation_payload():
    return {
        "schema_version": "sentinel.connection-observation.v1",
        "source_type": "replay",
        "source_record_id": "api-test-C1",
        "occurred_at": "2026-10-02T12:00:00Z",
        "src_ip": "198.51.100.10",
        "dst_ip": "192.0.2.20",
        "src_port": 49152,
        "dst_port": 443,
        "protocol": "tcp",
    }


def test_liveness_is_independent_of_database():
    with TestClient(api.app) as client:
        response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json()["status"] == "alive"


def test_ingestion_requires_exact_collector_bearer_token(monkeypatch):
    settings = Settings(
        database_url="postgresql+psycopg://unused:unused@localhost/unused",
        collector_token=TOKEN,
    )
    api.app.dependency_overrides[get_settings] = lambda: settings
    api.app.dependency_overrides[session_dependency] = lambda: DummySession()
    try:
        with TestClient(api.app) as client:
            missing = client.post("/v1/observations/connections", json=observation_payload())
            wrong = client.post(
                "/v1/observations/connections",
                json=observation_payload(),
                headers={"Authorization": "Bearer wrong-token"},
            )
    finally:
        api.app.dependency_overrides.clear()

    assert missing.status_code == 401
    assert wrong.status_code == 401


def test_ingestion_is_closed_when_api_token_is_not_configured():
    settings = Settings(
        database_url="postgresql+psycopg://unused:unused@localhost/unused"
    )
    api.app.dependency_overrides[get_settings] = lambda: settings
    api.app.dependency_overrides[session_dependency] = lambda: DummySession()
    try:
        with TestClient(api.app) as client:
            response = client.post(
                "/v1/observations/connections",
                json=observation_payload(),
                headers={"Authorization": f"Bearer {TOKEN}"},
            )
    finally:
        api.app.dependency_overrides.clear()

    assert response.status_code == 401


def test_authenticated_ingestion_returns_durable_identity(monkeypatch):
    observation_id = UUID("b1bc167a-9b97-48ef-9a96-2c0d317bdf49")
    settings = Settings(
        database_url="postgresql+psycopg://unused:unused@localhost/unused",
        collector_token=TOKEN,
    )
    monkeypatch.setattr(
        api,
        "ingest_observation",
        lambda _session, _observation: IngestResult(
            observation_id=observation_id,
            duplicate=False,
            processing_status="queued",
        ),
    )
    api.app.dependency_overrides[get_settings] = lambda: settings
    api.app.dependency_overrides[session_dependency] = lambda: DummySession()
    try:
        with TestClient(api.app) as client:
            response = client.post(
                "/v1/observations/connections",
                json=observation_payload(),
                headers={"Authorization": f"Bearer {TOKEN}"},
            )
    finally:
        api.app.dependency_overrides.clear()

    assert response.status_code == 202
    assert response.json() == {
        "observation_id": str(observation_id),
        "duplicate": False,
        "processing_status": "queued",
    }
