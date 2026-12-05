"""Control-plane service for runtime monitoring, telemetry, and alerts."""

from __future__ import annotations

from pydantic import BaseModel

from sandbox.isolation.models import ExecutionStatus
from security.monitoring.collectors import DockerTelemetryCollector
from security.monitoring.engine import MonitoringEngine, MonitorUnavailableError
from security.monitoring.models import (
    EventCategory,
    EventSource,
    FileChange,
    MonitoringSummary,
    RuntimeEvent,
    SecurityAlert,
)
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import ActionType, PolicyDecision


class OSEventIngestRequest(BaseModel):
    """Payload for submitting an observed OS/network/process event for policy comparison."""

    agent_id: str
    action: ActionType
    target: str
    category: EventCategory
    source: EventSource = EventSource.OS_AUDIT
    container_name: str | None = None
    details: dict = {}


class MonitoringService:
    """Coordinates runtime telemetry collection and policy-violation detection."""

    def __init__(
        self,
        permission_engine: PermissionEngine,
        *,
        engine: MonitoringEngine | None = None,
        docker_collector: DockerTelemetryCollector | None = None,
    ) -> None:
        self._engine = engine or MonitoringEngine(permission_engine)
        self._docker_collector = docker_collector or DockerTelemetryCollector()

    @property
    def engine(self) -> MonitoringEngine:
        """Return underlying MonitoringEngine instance."""
        return self._engine

    @property
    def healthy(self) -> bool:
        """Return whether the MonitoringEngine is operational."""
        return self._engine.healthy

    def set_healthy(self, healthy: bool) -> None:
        """Toggle monitor health state (used for fail-closed tests and recovery)."""
        self._engine.set_healthy(healthy)

    def assert_healthy(self) -> None:
        """Raise MonitorUnavailableError if monitoring is unavailable."""
        self._engine.assert_healthy()

    def record_policy_decision(self, decision: PolicyDecision) -> RuntimeEvent:
        """Record a permission decision and raise an alert if denied."""
        return self._engine.record_policy_decision(decision)

    def record_execution_started(
        self,
        *,
        agent_id: str,
        command: str,
        container_name: str | None = None,
    ) -> RuntimeEvent:
        """Record container execution start."""
        return self._engine.record_execution_started(
            agent_id=agent_id,
            command=command,
            container_name=container_name,
        )

    def record_execution_finished(
        self,
        *,
        agent_id: str,
        command: str,
        status: ExecutionStatus,
        exit_code: int | None,
        container_name: str | None = None,
        error: str | None = None,
    ) -> RuntimeEvent:
        """Record container execution exit, timeouts, or resource kills."""
        return self._engine.record_execution_finished(
            agent_id=agent_id,
            command=command,
            status=status,
            exit_code=exit_code,
            container_name=container_name,
            error=error,
        )

    def observe_file_changes(
        self,
        *,
        agent_id: str,
        changes: list[FileChange],
        container_name: str | None = None,
    ) -> list[RuntimeEvent]:
        """Compare observed workspace file changes against PermissionEngine."""
        return self._engine.observe_file_changes(
            agent_id=agent_id,
            changes=changes,
            container_name=container_name,
        )

    def ingest_os_event(self, payload: OSEventIngestRequest) -> RuntimeEvent:
        """Evaluate an externally observed OS/network event against security policy."""
        return self._engine.ingest_os_event(
            agent_id=payload.agent_id,
            action=payload.action,
            target=payload.target,
            category=payload.category,
            source=payload.source,
            container_name=payload.container_name,
            details=payload.details,
        )

    def list_events(
        self,
        *,
        agent_id: str | None = None,
        category: EventCategory | None = None,
        violations_only: bool = False,
        limit: int = 100,
    ) -> list[RuntimeEvent]:
        """Return filtered runtime events newest-first."""
        return self._engine.list_events(
            agent_id=agent_id,
            category=category,
            violations_only=violations_only,
            limit=limit,
        )

    def list_alerts(
        self,
        *,
        agent_id: str | None = None,
        unresolved_only: bool = False,
    ) -> list[SecurityAlert]:
        """Return security alerts newest-first."""
        return self._engine.list_alerts(agent_id=agent_id, unresolved_only=unresolved_only)

    def resolve_alert(self, alert_id: str) -> SecurityAlert | None:
        """Resolve an open security alert by ID."""
        return self._engine.resolve_alert(alert_id)

    def get_summary(self) -> MonitoringSummary:
        """Return aggregated monitoring counts."""
        return self._engine.get_summary()

    def list_running_containers(self) -> list[str]:
        """Return currently running Secured_Environment sandbox container names."""
        return self._docker_collector.list_running_sandbox_containers()


__all__ = ["MonitoringService", "MonitorUnavailableError", "OSEventIngestRequest"]
