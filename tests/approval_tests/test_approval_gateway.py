"""Tests for Phase 6 Approval Gateway: auth, expiry, attempt limits, and replay protection."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import HTTPException

from backend.api.approvals import (
    create_approval_request,
    decide_approval,
    get_approval,
    list_approvals,
    revoke_approval,
    verify_and_consume_approval,
)
from backend.config import Settings
from backend.main import create_app
from backend.services.approval_service import ApprovalService
from backend.services.sandbox_service import SandboxService
from sandbox.container_manager.docker_runner import ContainerRunOutcome, DockerRunner
from sandbox.container_manager.workspace import WorkspaceManager
from sandbox.isolation.models import (
    ExecutionStatus,
    IsolationProfile,
    SandboxCommandRequest,
)
from security.approval_gateway.gateway import ApprovalError, ApprovalGateway
from security.approval_gateway.models import (
    ApprovalConsumeInput,
    ApprovalDecisionInput,
    ApprovalStatus,
)
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import ActionRequest, ActionType

class StubDockerRunner(DockerRunner):
    """Test double verifying Docker runs only after valid token consumption."""

    def __init__(self) -> None:
        super().__init__()
        self.commands: list[str] = []

    def run_command(
        self,
        *,
        agent_id: str,
        workspace_host_path: Path,
        command: str,
        profile: IsolationProfile,
        timeout_seconds: int | None = None,
    ) -> ContainerRunOutcome:
        self.commands.append(command)
        return ContainerRunOutcome(
            status=ExecutionStatus.COMPLETED,
            executed=True,
            exit_code=0,
            stdout="installed\n",
            stderr="",
            container_name="secenv-approved-01",
        )

def test_rejects_denied_and_already_allowed_actions() -> None:
    gw = ApprovalGateway(permission_engine=PermissionEngine(), host_password="secret-owner-pass")

    try:
        gw.request_approval(
            ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/etc/shadow")
        )
        raise AssertionError("Denied action must not be eligible for approval")
    except ApprovalError as exc:
        assert exc.status_code == 403

    try:
        gw.request_approval(
            ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/workspace/data.csv")
        )
        raise AssertionError("Allowed action does not need approval")
    except ApprovalError as exc:
        assert exc.status_code == 409

def test_password_attempt_limits_lock_and_deny_request() -> None:
    gw = ApprovalGateway(
        permission_engine=PermissionEngine(),
        host_password="correct-horse-battery",
        max_attempts=3,
    )
    req = gw.request_approval(
        ActionRequest(agent_id="research-bot", action=ActionType.PACKAGE_INSTALL, target="pandas")
    )

    for expected_code in (401, 401, 403):
        try:
            gw.decide(req.approval_id, approve=True, password="wrong-password")
            raise AssertionError("Expected ApprovalError for wrong password")
        except ApprovalError as exc:
            assert exc.status_code == expected_code

    final = gw.get_request(req.approval_id)
    assert final is not None
    assert final.status == ApprovalStatus.DENIED
    assert final.attempts_used == 3

def test_expiry_prevents_approval_and_consumption() -> None:
    current_time = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
    gw = ApprovalGateway(
        permission_engine=PermissionEngine(),
        host_password="owner-password",
        ttl_seconds=60,
        clock=lambda: current_time,
    )
    req = gw.request_approval(
        ActionRequest(agent_id="research-bot", action=ActionType.PACKAGE_INSTALL, target="numpy")
    )

    current_time += timedelta(seconds=61)
    try:
        gw.decide(req.approval_id, approve=True, password="owner-password")
        raise AssertionError("Expected expired request to fail")
    except ApprovalError as exc:
        assert exc.status_code == 410

    expired = gw.get_request(req.approval_id)
    assert expired is not None
    assert expired.status == ApprovalStatus.EXPIRED

def test_single_use_replay_protection_and_scope_binding() -> None:
    gw = ApprovalGateway(permission_engine=PermissionEngine(), host_password="owner-password")
    req = gw.request_approval(
        ActionRequest(agent_id="research-bot", action=ActionType.PACKAGE_INSTALL, target="pandas==2.2.3")
    )
    outcome = gw.decide(req.approval_id, approve=True, password="owner-password")
    assert outcome.approval_token is not None
    assert "owner-password" not in outcome.model_dump_json()

    try:
        gw.consume_approval(
            approval_id=req.approval_id,
            approval_token=outcome.approval_token,
            agent_id="research-bot",
            action=ActionType.PACKAGE_INSTALL,
            normalized_target="scipy",
        )
        raise AssertionError("Expected scope mismatch failure")
    except ApprovalError as exc:
        assert exc.status_code == 403

    consumed = gw.consume_approval(
        approval_id=req.approval_id,
        approval_token=outcome.approval_token,
        agent_id="research-bot",
        action=ActionType.PACKAGE_INSTALL,
        normalized_target="pandas",
    )
    assert consumed.status == ApprovalStatus.CONSUMED

    try:
        gw.consume_approval(
            approval_id=req.approval_id,
            approval_token=outcome.approval_token,
            agent_id="research-bot",
            action=ActionType.PACKAGE_INSTALL,
            normalized_target="pandas",
        )
        raise AssertionError("Expected replay block")
    except ApprovalError as exc:
        assert exc.status_code == 409

def test_sandbox_approval_flow_and_fastapi_handlers(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            environment="testing",
            audit_db_path=str(tmp_path / "audit.db"),
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
            approval_password="host-secret-password",
        )
    )
    paths = set(app.openapi()["paths"].keys())
    assert "/api/v1/approvals/request" in paths
    assert "/api/v1/approvals" in paths
    assert "/api/v1/approvals/{approval_id}" in paths
    assert "/api/v1/approvals/{approval_id}/decide" in paths
    assert "/api/v1/approvals/{approval_id}/revoke" in paths
    assert "/api/v1/approvals/verify-consume" in paths

    approval_svc: ApprovalService = app.state.approval_service
    stub_runner = StubDockerRunner()
    sandbox = SandboxService(
        permission_service=app.state.permission_service,
        settings=Settings(sandbox_workspaces_dir=str(tmp_path / "workspaces")),
        workspace_manager=WorkspaceManager(tmp_path / "workspaces"),
        docker_runner=stub_runner,
        monitoring_service=app.state.monitoring_service,
        approval_service=approval_svc,
    )

    first_try = sandbox.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="pip install pandas")
    )
    assert first_try.status == ExecutionStatus.APPROVAL_REQUIRED
    assert first_try.executed is False
    assert first_try.approval_id is not None
    assert len(stub_runner.commands) == 0

    outcome = decide_approval(
        first_try.approval_id,
        ApprovalDecisionInput(approve=True, password="host-secret-password", note="Approved for task"),
        service=approval_svc,
    )
    assert outcome.approval_token is not None

    second_try = sandbox.execute_command(
        SandboxCommandRequest(
            agent_id="research-bot",
            command="pip install pandas",
            approval_id=first_try.approval_id,
            approval_token=outcome.approval_token,
        )
    )
    assert second_try.status == ExecutionStatus.COMPLETED
    assert second_try.executed is True
    assert len(stub_runner.commands) == 1

    replay_try = sandbox.execute_command(
        SandboxCommandRequest(
            agent_id="research-bot",
            command="pip install pandas",
            approval_id=first_try.approval_id,
            approval_token=outcome.approval_token,
        )
    )
    assert replay_try.status == ExecutionStatus.DENIED_BY_POLICY
    assert replay_try.executed is False

    extra = create_approval_request(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_DELETE, target="/workspace/data.csv"),
        service=approval_svc,
    )
    assert len(list_approvals(service=approval_svc)) >= 2
    assert get_approval(extra.approval_id, service=approval_svc).approval_id == extra.approval_id
    revoked = revoke_approval(extra.approval_id, service=approval_svc)
    assert revoked.status == ApprovalStatus.REVOKED

    try:
        verify_and_consume_approval(
            ApprovalConsumeInput(
                approval_id=extra.approval_id,
                approval_token="anything",
                agent_id="research-bot",
                action=ActionType.FILE_DELETE,
                target="/workspace/data.csv",
            ),
            service=approval_svc,
        )
        raise AssertionError("Expected HTTPException 403")
    except HTTPException as exc:
        assert exc.status_code == 403

    app.state.audit_service.close()
