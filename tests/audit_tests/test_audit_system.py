"""Tests for Phase 5 persistent SQLite audit logging, hash chain, and incidents."""

from pathlib import Path
import sqlite3

from fastapi import HTTPException

from audit.event_store import SQLiteAuditStore
from audit.models import AuditClassification, IncidentStatus
from backend.api.audit import (
    list_audit_events,
    list_audit_incidents,
    update_audit_incident,
    verify_audit_integrity,
)
from backend.config import Settings
from backend.main import create_app
from backend.services.audit_service import AuditService
from security.permission_engine.models import ActionRequest, ActionType, RiskLevel

def test_audit_store_persists_hash_chain_and_detects_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    service = AuditService(db_path=db_file)

    service.record_control_event(
        agent_id="research-bot",
        action="file_read",
        target="/workspace/data.csv",
        decision="ALLOW",
        risk_level=RiskLevel.LOW,
        classification=AuditClassification.ORDINARY,
        reason="Workspace read allowed.",
    )
    service.record_control_event(
        agent_id="research-bot",
        action="config_modify",
        target="/workspace/security/rules.py",
        decision="DENY",
        risk_level=RiskLevel.CRITICAL,
        classification=AuditClassification.SECURITY_INCIDENT,
        reason="Security config tampering blocked.",
    )

    integrity = service.verify_integrity()
    assert integrity.valid is True
    assert integrity.checked_records == 2

    incidents = service.list_incidents(agent_id="research-bot")
    assert len(incidents) == 1
    assert incidents[0].status == IncidentStatus.OPEN
    assert incidents[0].severity == RiskLevel.CRITICAL

    service.close()

    raw_conn = sqlite3.connect(str(db_file))
    raw_conn.execute("UPDATE audit_events SET decision = 'ALLOW' WHERE seq = 2")
    raw_conn.commit()
    raw_conn.close()

    reopened = SQLiteAuditStore(db_path=db_file)
    tamper_check = reopened.verify_integrity()
    assert tamper_check.valid is False
    assert "tamper" in tamper_check.message.lower()
    reopened.close()

def test_end_to_end_permission_and_audit_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "control_plane_audit.db"
    app = create_app(
        Settings(
            environment="testing",
            audit_db_path=str(db_file),
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
        )
    )
    paths = set(app.openapi()["paths"].keys())
    assert "/api/v1/audit/events" in paths
    assert "/api/v1/audit/incidents" in paths
    assert "/api/v1/audit/incidents/{incident_id}/status" in paths
    assert "/api/v1/audit/integrity" in paths

    perm = app.state.permission_service
    audit: AuditService = app.state.audit_service

    perm.evaluate_action(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/workspace/data.csv")
    )
    perm.evaluate_action(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/etc/shadow")
    )

    events = list_audit_events(service=audit)
    assert len(events) == 2

    incidents = list_audit_incidents(service=audit)
    assert len(incidents) == 1

    updated = update_audit_incident(
        incidents[0].incident_id,
        payload=__import__("audit.models", fromlist=["IncidentStatusUpdate"]).IncidentStatusUpdate(
            status=IncidentStatus.CONTAINED,
            notes="Verified /etc/shadow access was blocked by PermissionEngine.",
        ),
        service=audit,
    )
    assert updated.status == IncidentStatus.CONTAINED
    assert "blocked" in updated.notes

    integrity = verify_audit_integrity(service=audit)
    assert integrity.valid is True

    try:
        update_audit_incident(
            "inc-missing",
            payload=__import__("audit.models", fromlist=["IncidentStatusUpdate"]).IncidentStatusUpdate(
                status=IncidentStatus.RESOLVED
            ),
            service=audit,
        )
        raise AssertionError("Expected HTTPException 404")
    except HTTPException as exc:
        assert exc.status_code == 404

    audit.close()
