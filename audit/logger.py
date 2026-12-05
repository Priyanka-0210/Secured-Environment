"""Structured audit logger classifying and persisting Secured_Environment events."""

from audit.event_store import SQLiteAuditStore
from audit.models import AuditClassification, AuditRecord
from security.monitoring.models import EventCategory, RuntimeEvent
from security.permission_engine.models import RiskLevel


_INCIDENT_ACTIONS = {
    "config_modify",
    "privilege_escalation",
    "credential_access",
    "emergency_terminate",
}


class AuditLogger:
    """Classifies events and writes tamper-evident records to SQLiteAuditStore."""

    def __init__(self, store: SQLiteAuditStore) -> None:
        self._store = store

    @staticmethod
    def classify_runtime_event(event: RuntimeEvent) -> AuditClassification:
        """Distinguish ordinary activity, policy violations, and security incidents."""
        if not event.violation:
            return AuditClassification.ORDINARY
        if (
            event.category == EventCategory.SECURITY_VIOLATION
            or event.action in _INCIDENT_ACTIONS
            or event.risk_level == RiskLevel.CRITICAL
        ):
            return AuditClassification.SECURITY_INCIDENT
        return AuditClassification.POLICY_VIOLATION

    def log_runtime_event(self, event: RuntimeEvent) -> AuditRecord:
        """Convert a RuntimeEvent into a persistent AuditRecord."""
        classification = self.classify_runtime_event(event)
        reason = str(
            event.details.get("reason")
            or event.details.get("policy_reason")
            or event.details.get("error")
            or event.outcome
        )
        record = AuditRecord(
            event_id=event.event_id,
            timestamp=event.timestamp,
            agent_id=event.agent_id,
            action=event.action,
            target=event.target,
            decision=event.policy_decision.value if event.policy_decision else event.outcome,
            risk_level=event.risk_level,
            classification=classification,
            source=event.source.value,
            reason=reason,
            container_name=event.container_name,
            details=event.details,
        )
        return self._store.append_event(record)

    def log_control_event(
        self,
        *,
        agent_id: str,
        action: str,
        target: str,
        decision: str,
        risk_level: RiskLevel,
        classification: AuditClassification,
        reason: str,
        source: str = "control_plane",
        details: dict | None = None,
    ) -> AuditRecord:
        """Record an explicit control-plane audit event (approvals, emergency actions)."""
        record = AuditRecord(
            agent_id=agent_id,
            action=action,
            target=target,
            decision=decision,
            risk_level=risk_level,
            classification=classification,
            source=source,
            reason=reason,
            details=details or {},
        )
        return self._store.append_event(record)
