"""Control-plane service wrapping the Secured_Environment Permission Engine."""

from __future__ import annotations

from typing import TYPE_CHECKING

from backend.config import Settings
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import (
    ActionRequest,
    AgentProfile,
    Decision,
    PolicyDecision,
    PolicyRule,
    RiskLevel,
)

if TYPE_CHECKING:
    from backend.services.monitoring_service import MonitoringService


class PermissionService:
    """Manages agent profiles, policy rules, and fail-closed permission checks."""

    def __init__(
        self,
        settings: Settings | None = None,
        engine: PermissionEngine | None = None,
        monitoring_service: MonitoringService | None = None,
    ) -> None:
        self._settings = settings or Settings()
        self._engine = engine or PermissionEngine(fail_closed=self._settings.fail_closed)
        self._monitoring_service = monitoring_service

    @property
    def engine(self) -> PermissionEngine:
        """Return the underlying PermissionEngine instance."""
        return self._engine

    def attach_monitoring(self, monitoring_service: MonitoringService) -> None:
        """Attach a runtime MonitoringService to record policy evaluations."""
        self._monitoring_service = monitoring_service

    def evaluate_action(self, request: ActionRequest) -> PolicyDecision:
        """Evaluate an agent action request through the Permission Engine."""
        decision = self._engine.evaluate(request)
        if self._monitoring_service is not None:
            try:
                self._monitoring_service.record_policy_decision(decision)
            except Exception as exc:
                if self._settings.fail_closed:
                    return PolicyDecision(
                        agent_id=request.agent_id,
                        action=request.action,
                        target=request.target,
                        normalized_target=decision.normalized_target,
                        decision=Decision.DENY,
                        allowed=False,
                        requires_approval=False,
                        risk_level=RiskLevel.CRITICAL,
                        matched_rule_id="FAIL_CLOSED_MONITOR_UNAVAILABLE",
                        reason=f"Monitoring service unavailable; failing closed ({exc}).",
                    )
        return decision

    def list_agents(self) -> list[AgentProfile]:
        """Return all registered agent profiles."""
        return self._engine.list_agents()

    def get_agent(self, agent_id: str) -> AgentProfile | None:
        """Return a single agent profile by ID."""
        return self._engine.get_agent(agent_id)

    def register_agent(self, profile: AgentProfile) -> AgentProfile:
        """Register or update an agent profile in the engine."""
        return self._engine.register_agent(profile)

    def list_rules(self) -> list[PolicyRule]:
        """Return the ordered list of active policy rules."""
        return self._engine.list_rules()
