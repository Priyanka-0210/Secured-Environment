"""HTTP integration tests for Permission API endpoints via FastAPI TestClient."""

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app


pytestmark = pytest.mark.http


def test_evaluate_permission_endpoint_allow_deny_and_approval() -> None:
    app = create_app(Settings(environment="testing"))
    client = TestClient(app)

    allow_resp = client.post(
        "/api/v1/permissions/evaluate",
        json={
            "agent_id": "research-bot",
            "action": "file_read",
            "target": "/workspace/data.csv",
        },
    )
    assert allow_resp.status_code == 200
    assert allow_resp.json()["decision"] == "ALLOW"
    assert allow_resp.json()["allowed"] is True

    deny_resp = client.post(
        "/api/v1/permissions/evaluate",
        json={
            "agent_id": "research-bot",
            "action": "file_read",
            "target": "C:/Users/Owner/Documents/private.docx",
        },
    )
    assert deny_resp.status_code == 200
    assert deny_resp.json()["decision"] == "DENY"
    assert deny_resp.json()["allowed"] is False

    approval_resp = client.post(
        "/api/v1/permissions/evaluate",
        json={
            "agent_id": "research-bot",
            "action": "package_install",
            "target": "pandas",
        },
    )
    assert approval_resp.status_code == 200
    assert approval_resp.json()["decision"] == "REQUIRE_APPROVAL"
    assert approval_resp.json()["requires_approval"] is True


def test_agents_and_policy_endpoints() -> None:
    app = create_app(Settings(environment="testing"))
    client = TestClient(app)

    agents_resp = client.get("/api/v1/permissions/agents")
    assert agents_resp.status_code == 200
    assert any(a["agent_id"] == "research-bot" for a in agents_resp.json())

    policy_resp = client.get("/api/v1/permissions/policy")
    assert policy_resp.status_code == 200
    assert len(policy_resp.json()) > 0
