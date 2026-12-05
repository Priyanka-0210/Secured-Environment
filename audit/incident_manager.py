"""Security incident escalation and investigation manager."""

from audit.event_store import SQLiteAuditStore
from audit.models import AuditClassification, AuditRecord, IncidentRecord, IncidentStatus
from security.permission_engine.models import RiskLevel


class IncidentManager:
    """Creates and tracks security incidents from high-risk audit events."""

    def __init__(self, store: SQLiteAuditStore) -> None:
        self._store = store

    def evaluate_for_incident(self, record: AuditRecord) -> IncidentRecord | None:
        """Escalate security incidents and high/critical violations into incident records."""
        should_escalate = record.classification == AuditClassification.SECURITY_INCIDENT or (
            record.classification == AuditClassification.POLICY_VIOLATION
            and record.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}
        )
        if not should_escalate:
            return None

        incident = IncidentRecord(
            event_id=record.event_id,
            agent_id=record.agent_id,
            severity=record.risk_level,
            title=f"{record.classification.value}: {record.action}",
            description=record.reason,
            target=record.target,
            status=IncidentStatus.OPEN,
        )
        return self._store.create_incident(incident)

    def list_incidents(
        self,
        *,
        agent_id: str | None = None,
        status: IncidentStatus | None = None,
        limit: int = 100,
    ) -> list[IncidentRecord]:
        """List recorded incidents newest-first."""
        return self._store.list_incidents(agent_id=agent_id, status=status, limit=limit)

    def update_status(
        self,
        incident_id: str,
        status: IncidentStatus,
        notes: str = "",
    ) -> IncidentRecord | None:
        """Update investigation status and notes for an incident."""
        return self._store.update_incident_status(incident_id, status, notes=notes)
