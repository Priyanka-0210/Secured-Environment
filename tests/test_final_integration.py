"""Phase 8 dashboard and end-to-end control-plane integration tests."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app

def test_dashboard_assets_and_complete_openapi_routes(tmp_path: Path) -> None:
    dashboard_dir = Path("dashboard")
    assert (dashboard_dir / "index.html").is_file()
    assert (dashboard_dir / "styles.css").is_file()
    assert (dashboard_dir / "app.js").is_file()

    app = create_app(
        Settings(
            environment="testing",
            audit_db_path=str(tmp_path / "audit.db"),
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
        )
    )
    paths = set(app.openapi()["paths"].keys())
    expected = {
        "/",
        "/health",
        "/api/v1/permissions/evaluate",
        "/api/v1/permissions/actions",
        "/api/v1/sandbox/execute",
        "/api/v1/sandbox/files",
        "/api/v1/monitoring/summary",
        "/api/v1/audit/events",
        "/api/v1/audit/summary",
        "/api/v1/audit/incidents",
        "/api/v1/audit/integrity",
        "/api/v1/approvals/request",
        "/api/v1/approvals/{approval_id}/decide",
        "/api/v1/emergency/agents/{agent_id}/terminate",
        "/api/v1/emergency/hardening-status",
    }
    assert expected.issubset(paths)
    app.state.audit_service.close()

@pytest.mark.http
def test_full_http_control_plane_and_dashboard_workflow(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            environment="testing",
            audit_db_path=str(tmp_path / "e2e_audit.db"),
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
            approval_password="e2e-owner-password",
        )
    )
    client = TestClient(app)

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "Secured_Environment" in dash.text
    assert client.get("/dashboard/static/app.js").status_code == 200

    deny_res = client.post(
        "/api/v1/permissions/evaluate",
        json={
            "agent_id": "research-bot",
            "action": "file_read",
            "target": "C:/Users/Owner/Documents/secret.pdf",
        },
    )
    assert deny_res.status_code == 200
    assert deny_res.json()["decision"] == "DENY"
    assert len(client.get("/api/v1/audit/incidents").json()) == 1

    apr = client.post(
        "/api/v1/approvals/request",
        json={"agent_id": "research-bot", "action": "package_install", "target": "pandas"},
    )
    assert apr.status_code == 201
    apr_id = apr.json()["approval_id"]

    assert (
        client.post(
            f"/api/v1/approvals/{apr_id}/decide",
            json={"approve": True, "password": "wrong"},
        ).status_code
        == 401
    )

    granted = client.post(
        f"/api/v1/approvals/{apr_id}/decide",
        json={"approve": True, "password": "e2e-owner-password"},
    )
    assert granted.status_code == 200
    token = granted.json()["approval_token"]
    assert token

    consumed = client.post(
        "/api/v1/approvals/verify-consume",
        json={
            "approval_id": apr_id,
            "approval_token": token,
            "agent_id": "research-bot",
            "action": "package_install",
            "target": "pandas",
        },
    )
    assert consumed.status_code == 200
    assert consumed.json()["status"] == "CONSUMED"

    replay = client.post(
        "/api/v1/approvals/verify-consume",
        json={
            "approval_id": apr_id,
            "approval_token": token,
            "agent_id": "research-bot",
            "action": "package_install",
            "target": "pandas",
        },
    )
    assert replay.status_code == 409

    term = client.post(
        "/api/v1/emergency/agents/research-bot/terminate",
        json={"reason": "E2E emergency drill"},
    )
    assert term.status_code == 200
    assert term.json()["agent_suspended"] is True

    post_kill = client.post(
        "/api/v1/permissions/evaluate",
        json={"agent_id": "research-bot", "action": "file_read", "target": "/workspace/data.csv"},
    )
    assert post_kill.json()["decision"] == "DENY"

    resumed = client.post(
        "/api/v1/emergency/agents/research-bot/reactivate",
        json={"password": "e2e-owner-password", "reason": "Drill complete"},
    )
    assert resumed.status_code == 200

    integrity = client.get("/api/v1/audit/integrity").json()
    assert integrity["valid"] is True
    assert integrity["checked_records"] >= 5

    audit_summary = client.get("/api/v1/audit/summary").json()
    assert audit_summary["total_events"] == integrity["checked_records"]
    assert audit_summary["security_incidents"] >= 1
    assert len(client.get("/api/v1/permissions/actions").json()) >= 9
    assert isinstance(client.get("/api/v1/sandbox/files?agent_id=research-bot").json(), list)
    assert client.get("/favicon.ico").status_code == 204

    app.state.audit_service.close()
