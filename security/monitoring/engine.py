"""Runtime Monitoring Engine comparing actual activity against security policies."""

from collections import Counter, deque
import threading
from typing import Callable

from sandbox.isolation.models import ExecutionStatus
from security.monitoring.models import (
    EventCategory,
    EventSource,
    FileChange,
    MonitoringSummary,
    RuntimeEvent,
    SecurityAlert,
)
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import (
    ActionRequest,
    ActionType,
    Decision,
    PolicyDecision,
    RiskLevel,
)


_TAMPER_ACTIONS = {
    ActionType.CONFIG_MODIFY,
    ActionType.PRIVILEGE_ESCALATION,
    ActionType.CREDENTIAL_ACCESS,
}


class MonitorUnavailableError(RuntimeError):
    """Raised when the Monitoring Engine is unhealthy or disabled."""


class MonitoringEngine:
    """Observes runtime events and compares actual behavior against PermissionEngine."""

    def __init__(
        self,
        permission_engine: PermissionEngine,
        *,
        max_events: int = 5000,
        event_sink: Callable[[RuntimeEvent], None] | None = None,
    ) -> None:
        self._permission_engine = permission_engine
        self._events: deque[RuntimeEvent] = deque(maxlen=max_events)
        self._alerts: list[SecurityAlert] = []
        self._lock = threading.Lock()
        self._healthy = True
        self._event_sink = event_sink

    def attach_event_sink(self, sink: Callable[[RuntimeEvent], None]) -> None:
        """Attach a persistent audit sink invoked whenever a runtime event is recorded."""
        self._event_sink = sink

    @property
    def healthy(self) -> bool:
        """Return whether the Monitoring Engine is operational."""
        return self._healthy

    def set_healthy(self, healthy: bool) -> None:
        """Set monitor health status (used for fail-closed testing and recovery)."""
        self._healthy = healthy

    def assert_healthy(self) -> None:
        """Raise MonitorUnavailableError if monitoring is down (fail-closed hook)."""
        if not self._healthy:
            raise MonitorUnavailableError("Monitoring Engine is unavailable; failing closed.")

    def record_policy_decision(self, decision: PolicyDecision) -> RuntimeEvent:
        """Record a pre-execution policy evaluation and alert on denials."""
        self.assert_healthy()
        is_violation = decision.decision == Decision.DENY
        event = RuntimeEvent(
            agent_id=decision.agent_id,
            category=(
                EventCategory.SECURITY_VIOLATION
                if is_violation and decision.action in _TAMPER_ACTIONS
                else EventCategory.POLICY_CHECK
            ),
            source=EventSource.CONTROL_PLANE,
            action=decision.action.value,
            target=decision.normalized_target,
            outcome=decision.decision.value,
            risk_level=decision.risk_level,
            violation=is_violation,
            policy_decision=decision.decision,
            rule_id=decision.matched_rule_id,
            details={"reason": decision.reason, "raw_target": decision.target},
        )
        self._append_event(event)

        if is_violation:
            title = (
                "Restricted security control or privilege operation blocked"
                if decision.action in _TAMPER_ACTIONS
                else f"Unauthorized {decision.action.value} blocked"
            )
            self._append_alert(
                SecurityAlert(
                    agent_id=decision.agent_id,
                    severity=decision.risk_level,
                    title=title,
                    description=decision.reason,
                    target=decision.normalized_target,
                    event_id=event.event_id,
                    rule_id=decision.matched_rule_id,
                )
            )
        return event

    def record_execution_started(
        self,
        *,
        agent_id: str,
        command: str,
        container_name: str | None = None,
    ) -> RuntimeEvent:
        """Record that an approved command is starting inside an isolated container."""
        self.assert_healthy()
        event = RuntimeEvent(
            agent_id=agent_id,
            category=EventCategory.PROCESS,
            source=EventSource.DOCKER_RUNTIME,
            action="container_execution_started",
            target=command,
            outcome="STARTED",
            risk_level=RiskLevel.LOW,
            violation=False,
            container_name=container_name,
        )
        self._append_event(event)
        return event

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
        """Record container exit status, timeouts, and potential OOM/SIGKILL events."""
        self.assert_healthy()
        is_timeout = status == ExecutionStatus.TIMED_OUT
        is_oom_or_sigkill = exit_code == 137 and not is_timeout
        is_violation = is_timeout or is_oom_or_sigkill

        category = EventCategory.RESOURCE if is_violation else EventCategory.PROCESS
        risk = RiskLevel.HIGH if is_violation else RiskLevel.LOW
        details = {"exit_code": exit_code}
        if error:
            details["error"] = error

        event = RuntimeEvent(
            agent_id=agent_id,
            category=category,
            source=EventSource.DOCKER_RUNTIME,
            action="container_execution_finished",
            target=command,
            outcome=status.value.upper(),
            risk_level=risk,
            violation=is_violation,
            container_name=container_name,
            details=details,
        )
        self._append_event(event)

        if is_timeout:
            self._append_alert(
                SecurityAlert(
                    agent_id=agent_id,
                    severity=RiskLevel.HIGH,
                    title="Container execution timed out",
                    description=error or f"Command '{command}' exceeded time limit and was killed.",
                    target=command,
                    event_id=event.event_id,
                    rule_id="RUNTIME_TIMEOUT_ENFORCED",
                )
            )
        elif is_oom_or_sigkill:
            self._append_alert(
                SecurityAlert(
                    agent_id=agent_id,
                    severity=RiskLevel.HIGH,
                    title="Container killed (SIGKILL / OOM)",
                    description=f"Process terminated with exit code 137 while running '{command}'.",
                    target=command,
                    event_id=event.event_id,
                    rule_id="RUNTIME_RESOURCE_OR_KILL",
                )
            )
        return event

    def observe_file_changes(
        self,
        *,
        agent_id: str,
        changes: list[FileChange],
        container_name: str | None = None,
    ) -> list[RuntimeEvent]:
        """Compare observed workspace file mutations against PermissionEngine policies."""
        self.assert_healthy()
        recorded: list[RuntimeEvent] = []

        for change in changes:
            action = (
                ActionType.FILE_DELETE
                if change.change_type == "deleted"
                else ActionType.FILE_WRITE
            )
            policy_decision = self._permission_engine.evaluate(
                ActionRequest(
                    agent_id=agent_id,
                    action=action,
                    target=change.container_path,
                )
            )
            is_violation = policy_decision.decision != Decision.ALLOW
            risk = policy_decision.risk_level if is_violation else RiskLevel.LOW

            event = RuntimeEvent(
                agent_id=agent_id,
                category=EventCategory.FILESYSTEM,
                source=EventSource.WORKSPACE_DIFF,
                action=f"file_{change.change_type}",
                target=change.container_path,
                outcome="POLICY_VIOLATION" if is_violation else "COMPLIANT",
                risk_level=risk,
                violation=is_violation,
                policy_decision=policy_decision.decision,
                rule_id=policy_decision.matched_rule_id,
                container_name=container_name,
                details={
                    "size_bytes": change.size_bytes,
                    "policy_reason": policy_decision.reason,
                },
            )
            self._append_event(event)
            recorded.append(event)

            if is_violation:
                self._append_alert(
                    SecurityAlert(
                        agent_id=agent_id,
                        severity=policy_decision.risk_level,
                        title=f"Unauthorized workspace file {change.change_type} detected",
                        description=(
                            f"Runtime diff observed {change.change_type} on '{change.container_path}': "
                            f"{policy_decision.reason}"
                        ),
                        target=change.container_path,
                        event_id=event.event_id,
                        rule_id=policy_decision.matched_rule_id,
                    )
                )

        return recorded

    def ingest_os_event(
        self,
        *,
        agent_id: str,
        action: ActionType,
        target: str,
        category: EventCategory,
        source: EventSource = EventSource.OS_AUDIT,
        container_name: str | None = None,
        details: dict | None = None,
    ) -> RuntimeEvent:
        """Evaluate an externally observed OS/network/process event against policy."""
        self.assert_healthy()
        policy_decision = self._permission_engine.evaluate(
            ActionRequest(agent_id=agent_id, action=action, target=target)
        )
        is_violation = policy_decision.decision != Decision.ALLOW

        event = RuntimeEvent(
            agent_id=agent_id,
            category=category,
            source=source,
            action=action.value,
            target=policy_decision.normalized_target,
            outcome="POLICY_VIOLATION" if is_violation else "COMPLIANT",
            risk_level=policy_decision.risk_level if is_violation else RiskLevel.LOW,
            violation=is_violation,
            policy_decision=policy_decision.decision,
            rule_id=policy_decision.matched_rule_id,
            container_name=container_name,
            details=details or {},
        )
        self._append_event(event)

        if is_violation:
            self._append_alert(
                SecurityAlert(
                    agent_id=agent_id,
                    severity=policy_decision.risk_level,
                    title=f"Runtime {action.value} policy violation detected",
                    description=policy_decision.reason,
                    target=policy_decision.normalized_target,
                    event_id=event.event_id,
                    rule_id=policy_decision.matched_rule_id,
                )
            )
        return event

    def list_events(
        self,
        *,
        agent_id: str | None = None,
        category: EventCategory | None = None,
        violations_only: bool = False,
        limit: int = 100,
    ) -> list[RuntimeEvent]:
        """Return recent runtime events newest-first matching optional filters."""
        with self._lock:
            items = list(reversed(self._events))
        if agent_id is not None:
            items = [e for e in items if e.agent_id == agent_id]
        if category is not None:
            items = [e for e in items if e.category == category]
        if violations_only:
            items = [e for e in items if e.violation]
        return items[:limit]

    def list_alerts(
        self,
        *,
        agent_id: str | None = None,
        unresolved_only: bool = False,
    ) -> list[SecurityAlert]:
        """Return security alerts newest-first."""
        with self._lock:
            items = list(reversed(self._alerts))
        if agent_id is not None:
            items = [a for a in items if a.agent_id == agent_id]
        if unresolved_only:
            items = [a for a in items if not a.resolved]
        return items

    def resolve_alert(self, alert_id: str) -> SecurityAlert | None:
        """Mark an alert as resolved and return it, or None if not found."""
        with self._lock:
            for alert in self._alerts:
                if alert.alert_id == alert_id:
                    alert.resolved = True
                    return alert
        return None

    def get_summary(self) -> MonitoringSummary:
        """Return aggregated event and alert counts."""
        with self._lock:
            events_copy = list(self._events)
            alerts_copy = list(self._alerts)

        counts = Counter(e.category.value for e in events_copy)
        return MonitoringSummary(
            healthy=self._healthy,
            total_events=len(events_copy),
            total_violations=sum(1 for e in events_copy if e.violation),
            open_alerts=sum(1 for a in alerts_copy if not a.resolved),
            events_by_category=dict(counts),
        )

    def _append_event(self, event: RuntimeEvent) -> None:
        with self._lock:
            self._events.append(event)
        if self._event_sink is not None:
            self._event_sink(event)

    def _append_alert(self, alert: SecurityAlert) -> None:
        with self._lock:
            self._alerts.append(alert)
