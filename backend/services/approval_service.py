"""Control-plane service for human-in-the-loop approvals with audit logging."""

from __future__ import annotations

from audit.models import AuditClassification
from backend.config import Settings
from backend.services.audit_service import AuditService
from security.approval_gateway.gateway import ApprovalError, ApprovalGateway
from security.approval_gateway.models import (
    ApprovalConsumeInput,
    ApprovalDecisionInput,
    ApprovalDecisionOutcome,
    ApprovalRecord,
    ApprovalStatus,
)
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import ActionRequest, ActionType, RiskLevel


class ApprovalService:
    """Coordinates ApprovalGateway decisions and records every step to AuditService."""

    def __init__(
        self,
        *,
        permission_engine: PermissionEngine,
        audit_service: AuditService | None = None,
        settings: Settings | None = None,
        gateway: ApprovalGateway | None = None,
    ) -> None:
        cfg = settings or Settings()
        self._permission_engine = permission_engine
        self._audit_service = audit_service
        self._gateway = gateway or ApprovalGateway(
            permission_engine=permission_engine,
            host_password=cfg.approval_password,
            ttl_seconds=cfg.approval_ttl_seconds,
            max_attempts=cfg.approval_max_attempts,
        )

    @property
    def gateway(self) -> ApprovalGateway:
        """Return underlying ApprovalGateway."""
        return self._gateway

    def request_approval(self, request: ActionRequest) -> ApprovalRecord:
        """Register an eligible REQUIRE_APPROVAL operation."""
        record = self._gateway.request_approval(request)
        if self._audit_service is not None:
            self._audit_service.record_control_event(
                agent_id=record.agent_id,
                action="approval_requested",
                target=record.normalized_target,
                decision="PENDING",
                risk_level=record.risk_level,
                classification=AuditClassification.ORDINARY,
                reason=record.reason,
                details={"approval_id": record.approval_id, "requested_action": record.action.value},
            )
        return record

    def decide(self, approval_id: str, payload: ApprovalDecisionInput) -> ApprovalDecisionOutcome:
        """Authenticate host operator and record approval/denial/failed password attempts."""
        try:
            outcome = self._gateway.decide(
                approval_id,
                approve=payload.approve,
                password=payload.password,
                note=payload.note,
            )
        except ApprovalError as exc:
            if self._audit_service is not None and exc.status_code in {401, 403}:
                record = self._gateway.get_request(approval_id)
                self._audit_service.record_control_event(
                    agent_id=record.agent_id if record else "unknown",
                    action="approval_auth_failed",
                    target=record.normalized_target if record else approval_id,
                    decision="DENY",
                    risk_level=RiskLevel.HIGH if exc.status_code == 403 else RiskLevel.MEDIUM,
                    classification=(
                        AuditClassification.SECURITY_INCIDENT
                        if exc.status_code == 403
                        else AuditClassification.POLICY_VIOLATION
                    ),
                    reason=str(exc),
                    details={"approval_id": approval_id},
                )
            raise

        if self._audit_service is not None:
            self._audit_service.record_control_event(
                agent_id=outcome.record.agent_id,
                action="approval_granted" if payload.approve else "approval_denied",
                target=outcome.record.normalized_target,
                decision=outcome.record.status.value,
                risk_level=outcome.record.risk_level,
                classification=AuditClassification.ORDINARY,
                reason=outcome.message,
                details={"approval_id": approval_id},
            )
        return outcome

    def consume_approval(
        self,
        *,
        approval_id: str,
        approval_token: str,
        agent_id: str,
        action: ActionType,
        normalized_target: str,
    ) -> ApprovalRecord:
        """Validate and consume a one-time approval token, logging replay/mismatch failures."""
        try:
            record = self._gateway.consume_approval(
                approval_id=approval_id,
                approval_token=approval_token,
                agent_id=agent_id,
                action=action,
                normalized_target=normalized_target,
            )
        except ApprovalError as exc:
            if self._audit_service is not None:
                self._audit_service.record_control_event(
                    agent_id=agent_id,
                    action="approval_consume_rejected",
                    target=normalized_target,
                    decision="DENY",
                    risk_level=RiskLevel.HIGH,
                    classification=AuditClassification.SECURITY_INCIDENT,
                    reason=str(exc),
                    details={"approval_id": approval_id, "requested_action": action.value},
                )
            raise

        if self._audit_service is not None:
            self._audit_service.record_control_event(
                agent_id=record.agent_id,
                action="approval_consumed",
                target=record.normalized_target,
                decision="ALLOW",
                risk_level=record.risk_level,
                classification=AuditClassification.ORDINARY,
                reason="Scoped one-time approval token verified and consumed.",
                details={"approval_id": approval_id},
            )
        return record

    def verify_and_consume_request(self, payload: ApprovalConsumeInput) -> ApprovalRecord:
        """Normalize target via PermissionEngine and consume an approval token."""
        decision = self._permission_engine.evaluate(
            ActionRequest(
                agent_id=payload.agent_id,
                action=payload.action,
                target=payload.target,
            )
        )
        return self.consume_approval(
            approval_id=payload.approval_id,
            approval_token=payload.approval_token,
            agent_id=payload.agent_id,
            action=payload.action,
            normalized_target=decision.normalized_target,
        )

    def revoke_approval(self, approval_id: str, reason: str = "Revoked by host operator.") -> ApprovalRecord:
        """Revoke a pending or approved request."""
        record = self._gateway.revoke_approval(approval_id, reason=reason)
        if self._audit_service is not None:
            self._audit_service.record_control_event(
                agent_id=record.agent_id,
                action="approval_revoked",
                target=record.normalized_target,
                decision="REVOKED",
                risk_level=RiskLevel.MEDIUM,
                classification=AuditClassification.ORDINARY,
                reason=reason,
                details={"approval_id": approval_id},
            )
        return record

    def revoke_all_for_agent(self, agent_id: str) -> int:
        """Revoke all active/pending approvals for a terminated or suspended agent."""
        return self._gateway.revoke_all_for_agent(agent_id)

    def list_requests(
        self,
        *,
        agent_id: str | None = None,
        status: ApprovalStatus | None = None,
    ) -> list[ApprovalRecord]:
        """List approval requests newest-first."""
        return self._gateway.list_requests(agent_id=agent_id, status=status)

    def get_request(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch an approval request by ID."""
        return self._gateway.get_request(approval_id)
