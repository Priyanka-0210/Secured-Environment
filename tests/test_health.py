"""Phase 1 HTTP tests for the Secured_Environment FastAPI foundation and config."""

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import app, create_app


pytestmark = pytest.mark.http
client = TestClient(app)


def test_health_returns_ok_and_fail_closed_default() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "Secured_Environment"
    assert payload["version"] == "0.1.0"
    assert payload["fail_closed"] is True


def test_root_returns_service_metadata() -> None:
    response = client.get("/")
    assert response.status_code == 200
    payload = response.json()
    assert payload["service"] == "Secured_Environment"
    assert payload["health_endpoint"] == "/health"
    assert payload["docs_endpoint"] == "/docs"


def test_custom_settings_override() -> None:
    custom = Settings(environment="testing", fail_closed=True, port=9000)
    custom_app = create_app(settings=custom)
    custom_client = TestClient(custom_app)

    response = custom_client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["environment"] == "testing"
    assert payload["fail_closed"] is True
