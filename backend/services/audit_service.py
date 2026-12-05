"""Control-plane service for persistent audit logging and incident investigation."""

from pathlib import Path

from audit.event_store import SQLiteAuditStore
from audit.incident_manager import IncidentManager
from audit.logger import AuditLogger
from audit.models import (
    AuditClassification,
    AuditIntegrityResult,
    AuditRecord,
    AuditSummary,
    IncidentRecord,
    IncidentStatus,
)
from security.monitoring.models import RuntimeEvent
from security.permission_engine.models import RiskLevel


class AuditService:
    """Persists runtime events, maintains hash-chain integrity, and escalates incidents."""

    def __init__(self, db_path: str | Path = ".audit_data/audit.db") -> None:
        self._store = SQLiteAuditStore(db_path=db_path)
        self._logger = AuditLogger(self._store)
        self._incidents = IncidentManager(self._store)

    @property
    def store(self) -> SQLiteAuditStore:
        """Return underlying SQLiteAuditStore."""
        return self._store

    def record_runtime_event(self, event: RuntimeEvent) -> AuditRecord:
        """Persist a RuntimeEvent and auto-escalate high-severity incidents."""
        record = self._logger.log_runtime_event(event)
        self._incidents.evaluate_for_incident(record)
        return record

    def record_control_event(
        self,
        *,
        agent_id: str,
        action: str,
        target: str,
        decision: str,
        risk_level: RiskLevel,
        classification: AuditClassification,
        reason: str,
        details: dict | None = None,
    ) -> AuditRecord:
        """Persist an explicit control-plane action and escalate if incident-grade."""
        record = self._logger.log_control_event(
            agent_id=agent_id,
            action=action,
            target=target,
            decision=decision,
            risk_level=risk_level,
            classification=classification,
            reason=reason,
            details=details,
        )
        self._incidents.evaluate_for_incident(record)
        return record

    def query_events(
        self,
        *,
        agent_id: str | None = None,
        classification: AuditClassification | None = None,
        risk_level: RiskLevel | None = None,
        limit: int = 100,
    ) -> list[AuditRecord]:
        """Query persisted audit records newest-first."""
        return self._store.query_events(
            agent_id=agent_id,
            classification=classification,
            risk_level=risk_level,
            limit=limit,
        )

    def list_incidents(
        self,
        *,
        agent_id: str | None = None,
        status: IncidentStatus | None = None,
        limit: int = 100,
    ) -> list[IncidentRecord]:
        """List security incidents newest-first."""
        return self._incidents.list_incidents(agent_id=agent_id, status=status, limit=limit)

    def update_incident_status(
        self,
        incident_id: str,
        status: IncidentStatus,
        notes: str = "",
    ) -> IncidentRecord | None:
        """Update status and notes on an existing incident."""
        return self._incidents.update_status(incident_id, status, notes=notes)

    def verify_integrity(self) -> AuditIntegrityResult:
        """Verify SHA-256 hash chain across all stored audit records."""
        return self._store.verify_integrity()

    def get_summary(self) -> AuditSummary:
        """Return persisted event and incident counts from SQLite."""
        return self._store.get_summary()

    def close(self) -> None:
        """Close persistent database resources."""
        self._store.close()
