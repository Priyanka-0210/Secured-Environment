"""Emergency control, agent termination, and security hardening status service."""

from __future__ import annotations

from pydantic import BaseModel, Field

from audit.models import AuditClassification, AuditIntegrityResult
from backend.services.approval_service import ApprovalService
from backend.services.audit_service import AuditService
from backend.services.permission_service import PermissionService
from backend.services.sandbox_service import SandboxService
from sandbox.isolation.hardening import RuntimeCapabilities, probe_runtime_capabilities
from sandbox.isolation.models import IsolationProfile
from security.permission_engine.models import RiskLevel


class EmergencyTerminateRequest(BaseModel):
    """Reason provided when terminating/suspending an agent."""

    reason: str = Field(default="Emergency kill triggered by system owner.", max_length=512)


class EmergencyReactivateRequest(BaseModel):
    """Host-authenticated request to reactivate a suspended agent."""

    password: str = Field(..., min_length=1, max_length=256)
    reason: str = Field(default="Verified safe to resume.", max_length=512)


class EmergencyTerminateResult(BaseModel):
    """Outcome of an emergency agent termination."""

    agent_id: str
    agent_suspended: bool
    revoked_approvals: int
    killed_containers: list[str]
    reason: str


class HardeningStatusResponse(BaseModel):
    """Overall security posture and host runtime capabilities."""

    fail_closed: bool
    monitoring_healthy: bool
    audit_integrity: AuditIntegrityResult
    isolation_profile: IsolationProfile
    runtime_capabilities: RuntimeCapabilities


class EmergencyService:
    """Executes emergency containment: suspend agent, revoke tokens, kill containers."""

    def __init__(
        self,
        *,
        permission_service: PermissionService,
        approval_service: ApprovalService,
        audit_service: AuditService,
        sandbox_service: SandboxService,
        monitoring_healthy_fn,
    ) -> None:
        self._permission_service = permission_service
        self._approval_service = approval_service
        self._audit_service = audit_service
        self._sandbox_service = sandbox_service
        self._monitoring_healthy_fn = monitoring_healthy_fn

    def terminate_agent(self, agent_id: str, reason: str) -> EmergencyTerminateResult | None:
        """Immediately suspend agent, revoke all approvals, kill containers, and audit."""
        agent = self._permission_service.get_agent(agent_id)
        if agent is None:
            return None

        updated_agent = agent.model_copy(update={"active": False})
        self._permission_service.register_agent(updated_agent)
        revoked_count = self._approval_service.revoke_all_for_agent(agent_id)
        killed = self._sandbox_service.docker_runner.kill_agent_containers(agent_id)

        self._audit_service.record_control_event(
            agent_id=agent_id,
            action="emergency_terminate",
            target=f"agent:{agent_id}",
            decision="CONTAINED",
            risk_level=RiskLevel.CRITICAL,
            classification=AuditClassification.SECURITY_INCIDENT,
            reason=reason,
            details={
                "revoked_approvals": revoked_count,
                "killed_containers": killed,
            },
        )
        return EmergencyTerminateResult(
            agent_id=agent_id,
            agent_suspended=True,
            revoked_approvals=revoked_count,
            killed_containers=killed,
            reason=reason,
        )

    def reactivate_agent(
        self, agent_id: str, *, password: str, reason: str
    ) -> tuple[bool, str]:
        """Verify host password before re-enabling a suspended agent."""
        agent = self._permission_service.get_agent(agent_id)
        if agent is None:
            return False, f"Agent '{agent_id}' not found."
        if not self._approval_service.gateway._verifier.verify(password):
            self._audit_service.record_control_event(
                agent_id=agent_id,
                action="agent_reactivate_auth_failed",
                target=f"agent:{agent_id}",
                decision="DENY",
                risk_level=RiskLevel.HIGH,
                classification=AuditClassification.SECURITY_INCIDENT,
                reason="Invalid host password during agent reactivation attempt.",
            )
            return False, "Invalid host password."

        self._permission_service.register_agent(agent.model_copy(update={"active": True}))
        self._audit_service.record_control_event(
            agent_id=agent_id,
            action="agent_reactivated",
            target=f"agent:{agent_id}",
            decision="ALLOW",
            risk_level=RiskLevel.MEDIUM,
            classification=AuditClassification.ORDINARY,
            reason=reason,
        )
        return True, f"Agent '{agent_id}' reactivated."

    def get_hardening_status(self) -> HardeningStatusResponse:
        """Report fail-closed posture, monitoring health, audit integrity, and runtime probes."""
        profile = self._sandbox_service.isolation_profile
        caps = probe_runtime_capabilities(
            seccomp_profile_path=profile.seccomp_profile or "security/policies/seccomp_agent.json",
            agent_image=profile.image,
        )
        return HardeningStatusResponse(
            fail_closed=self._permission_service.engine.fail_closed,
            monitoring_healthy=bool(self._monitoring_healthy_fn()),
            audit_integrity=self._audit_service.verify_integrity(),
            isolation_profile=profile,
            runtime_capabilities=caps,
        )
