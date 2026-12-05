"""Control-plane orchestration service for gated sandbox execution."""

from pydantic import BaseModel

from backend.config import Settings
from backend.services.approval_service import ApprovalService
from backend.services.monitoring_service import MonitoringService, MonitorUnavailableError
from backend.services.permission_service import PermissionService
from sandbox.container_manager.docker_runner import DockerRunner
from sandbox.container_manager.workspace import WorkspaceManager
from sandbox.isolation.hardening import SecretScrubber
from sandbox.isolation.models import (
    ExecutionResult,
    ExecutionStatus,
    IsolationProfile,
    SandboxCommandRequest,
    SandboxFileReadRequest,
    SandboxFileWriteRequest,
)
from sandbox.resource_limits.limits import ResourceLimits
from security.approval_gateway.gateway import ApprovalError
from security.monitoring.collectors import (
    capture_workspace_snapshot,
    diff_workspace_snapshots,
)
from security.permission_engine.models import ActionRequest, ActionType, Decision, PolicyDecision
from security.permission_engine.path_utils import UnsafeTargetError


class SandboxFileResult(BaseModel):
    """Outcome of a policy-gated workspace file read or write."""

    agent_id: str
    path: str
    success: bool
    content: str | None = None
    policy_decision: PolicyDecision
    error: str | None = None


class SandboxService:
    """Gates all sandbox workspace and container actions behind PermissionEngine."""

    def __init__(
        self,
        *,
        permission_service: PermissionService,
        settings: Settings | None = None,
        workspace_manager: WorkspaceManager | None = None,
        docker_runner: DockerRunner | None = None,
        isolation_profile: IsolationProfile | None = None,
        monitoring_service: MonitoringService | None = None,
        approval_service: ApprovalService | None = None,
    ) -> None:
        self._settings = settings or Settings()
        self._permission_service = permission_service
        self._monitoring_service = monitoring_service
        self._approval_service = approval_service
        self._scrubber = SecretScrubber(exact_secrets=[self._settings.approval_password])
        self._workspace_manager = workspace_manager or WorkspaceManager(
            self._settings.sandbox_workspaces_dir
        )
        self._docker_runner = docker_runner or DockerRunner()
        self._profile = isolation_profile or IsolationProfile(
            image=self._settings.sandbox_image,
            container_workspace=self._settings.workspace_root,
            limits=ResourceLimits(timeout_seconds=self._settings.sandbox_timeout_seconds),
        )

    @property
    def isolation_profile(self) -> IsolationProfile:
        """Return the active container hardening profile."""
        return self._profile

    @property
    def docker_runner(self) -> DockerRunner:
        """Return the active DockerRunner instance."""
        return self._docker_runner

    def execute_command(self, request: SandboxCommandRequest) -> ExecutionResult:
        """Evaluate command permission and run inside an isolated container only if ALLOWed."""
        decision = self._permission_service.evaluate_action(
            ActionRequest(
                agent_id=request.agent_id,
                action=ActionType.COMMAND_EXECUTE,
                target=request.command,
                justification=request.justification,
            )
        )

        if decision.decision == Decision.REQUIRE_APPROVAL:
            if (
                self._approval_service is not None
                and request.approval_id
                and request.approval_token
            ):
                try:
                    self._approval_service.consume_approval(
                        approval_id=request.approval_id,
                        approval_token=request.approval_token,
                        agent_id=request.agent_id,
                        action=ActionType.COMMAND_EXECUTE,
                        normalized_target=decision.normalized_target,
                    )
                except ApprovalError as exc:
                    return ExecutionResult(
                        agent_id=request.agent_id,
                        command=request.command,
                        status=ExecutionStatus.DENIED_BY_POLICY,
                        executed=False,
                        approval_id=request.approval_id,
                        policy_decision=decision,
                        error=str(exc),
                    )
            else:
                pending_id: str | None = None
                if self._approval_service is not None:
                    pending = self._approval_service.request_approval(
                        ActionRequest(
                            agent_id=request.agent_id,
                            action=ActionType.COMMAND_EXECUTE,
                            target=request.command,
                            justification=request.justification,
                        )
                    )
                    pending_id = pending.approval_id
                return ExecutionResult(
                    agent_id=request.agent_id,
                    command=request.command,
                    status=ExecutionStatus.APPROVAL_REQUIRED,
                    executed=False,
                    approval_id=pending_id,
                    policy_decision=decision,
                    error=decision.reason,
                )

        elif decision.decision != Decision.ALLOW or not decision.allowed:
            return ExecutionResult(
                agent_id=request.agent_id,
                command=request.command,
                status=ExecutionStatus.DENIED_BY_POLICY,
                executed=False,
                policy_decision=decision,
                error=decision.reason,
            )

        try:
            agent_workspace = self._workspace_manager.ensure_agent_workspace(request.agent_id)
        except UnsafeTargetError as exc:
            return ExecutionResult(
                agent_id=request.agent_id,
                command=request.command,
                status=ExecutionStatus.EXECUTION_ERROR,
                executed=False,
                policy_decision=decision,
                error=f"Workspace validation failed: {exc}",
            )

        before_snapshot = capture_workspace_snapshot(
            agent_workspace, self._profile.container_workspace
        )

        if self._monitoring_service is not None:
            try:
                self._monitoring_service.record_execution_started(
                    agent_id=request.agent_id,
                    command=request.command,
                )
            except MonitorUnavailableError as exc:
                return ExecutionResult(
                    agent_id=request.agent_id,
                    command=request.command,
                    status=ExecutionStatus.EXECUTION_ERROR,
                    executed=False,
                    policy_decision=decision,
                    error=str(exc),
                )

        outcome = self._docker_runner.run_command(
            agent_id=request.agent_id,
            workspace_host_path=agent_workspace,
            command=request.command,
            profile=self._profile,
            timeout_seconds=request.timeout_seconds,
        )

        if self._monitoring_service is not None:
            after_snapshot = capture_workspace_snapshot(
                agent_workspace, self._profile.container_workspace
            )
            changes = diff_workspace_snapshots(before_snapshot, after_snapshot)
            try:
                if changes:
                    self._monitoring_service.observe_file_changes(
                        agent_id=request.agent_id,
                        changes=changes,
                        container_name=outcome.container_name,
                    )
                self._monitoring_service.record_execution_finished(
                    agent_id=request.agent_id,
                    command=request.command,
                    status=outcome.status,
                    exit_code=outcome.exit_code,
                    container_name=outcome.container_name,
                    error=outcome.error,
                )
            except MonitorUnavailableError:
                pass

        return ExecutionResult(
            agent_id=request.agent_id,
            command=request.command,
            status=outcome.status,
            executed=outcome.executed,
            exit_code=outcome.exit_code,
            stdout=self._scrubber.scrub(outcome.stdout),
            stderr=self._scrubber.scrub(outcome.stderr),
            container_name=outcome.container_name,
            policy_decision=decision,
            error=self._scrubber.scrub(outcome.error) if outcome.error else None,
        )

    def write_workspace_file(self, request: SandboxFileWriteRequest) -> SandboxFileResult:
        """Write a file into an agent's workspace only when PermissionEngine returns ALLOW."""
        decision = self._permission_service.evaluate_action(
            ActionRequest(
                agent_id=request.agent_id,
                action=ActionType.FILE_WRITE,
                target=request.path,
            )
        )
        if decision.decision != Decision.ALLOW or not decision.allowed:
            return SandboxFileResult(
                agent_id=request.agent_id,
                path=request.path,
                success=False,
                policy_decision=decision,
                error=decision.reason,
            )

        try:
            self._workspace_manager.write_file(
                request.agent_id,
                request.path,
                request.content,
                container_workspace=self._profile.container_workspace,
            )
        except UnsafeTargetError as exc:
            return SandboxFileResult(
                agent_id=request.agent_id,
                path=request.path,
                success=False,
                policy_decision=decision,
                error=str(exc),
            )

        return SandboxFileResult(
            agent_id=request.agent_id,
            path=decision.normalized_target,
            success=True,
            policy_decision=decision,
        )

    def read_workspace_file(self, request: SandboxFileReadRequest) -> SandboxFileResult:
        """Read a file from an agent's workspace only when PermissionEngine returns ALLOW."""
        decision = self._permission_service.evaluate_action(
            ActionRequest(
                agent_id=request.agent_id,
                action=ActionType.FILE_READ,
                target=request.path,
            )
        )
        if decision.decision != Decision.ALLOW or not decision.allowed:
            return SandboxFileResult(
                agent_id=request.agent_id,
                path=request.path,
                success=False,
                policy_decision=decision,
                error=decision.reason,
            )

        try:
            content = self._workspace_manager.read_file(
                request.agent_id,
                request.path,
                container_workspace=self._profile.container_workspace,
            )
        except FileNotFoundError:
            return SandboxFileResult(
                agent_id=request.agent_id,
                path=decision.normalized_target,
                success=False,
                policy_decision=decision,
                error="File not found inside agent workspace.",
            )
        except UnsafeTargetError as exc:
            return SandboxFileResult(
                agent_id=request.agent_id,
                path=request.path,
                success=False,
                policy_decision=decision,
                error=str(exc),
            )

        return SandboxFileResult(
            agent_id=request.agent_id,
            path=decision.normalized_target,
            success=True,
            content=content,
            policy_decision=decision,
        )

    def list_workspace_files(self, agent_id: str) -> list[dict[str, object]]:
        """List actual files inside an agent's isolated workspace directory."""
        try:
            return self._workspace_manager.list_files(
                agent_id, container_workspace=self._profile.container_workspace
            )
        except UnsafeTargetError:
            return []
