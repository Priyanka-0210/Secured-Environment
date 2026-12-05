"""Unit and gated-service tests for Phase 3 container and workspace isolation."""

from pathlib import Path
import subprocess

from backend.api.sandbox import (
    execute_in_sandbox,
    get_isolation_profile,
    read_sandbox_file,
    write_sandbox_file,
)
from backend.config import Settings
from backend.main import create_app
from backend.services.permission_service import PermissionService
from backend.services.sandbox_service import SandboxService
from sandbox.container_manager.docker_runner import ContainerRunOutcome, DockerRunner
from sandbox.container_manager.workspace import WorkspaceManager
from sandbox.isolation.models import (
    ExecutionStatus,
    IsolationProfile,
    SandboxCommandRequest,
    SandboxFileReadRequest,
    SandboxFileWriteRequest,
)
from security.permission_engine.models import Decision
from security.permission_engine.path_utils import UnsafeTargetError


class FakeDockerRunner(DockerRunner):
    """Test double recording commands passed by SandboxService."""

    def __init__(self, outcome: ContainerRunOutcome | None = None) -> None:
        super().__init__()
        self.calls: list[dict] = []
        self._outcome = outcome

    def run_command(
        self,
        *,
        agent_id: str,
        workspace_host_path: Path,
        command: str,
        profile: IsolationProfile,
        timeout_seconds: int | None = None,
    ) -> ContainerRunOutcome:
        self.calls.append(
            {
                "agent_id": agent_id,
                "workspace_host_path": workspace_host_path,
                "command": command,
                "profile": profile,
                "timeout_seconds": timeout_seconds,
            }
        )
        return self._outcome or ContainerRunOutcome(
            status=ExecutionStatus.COMPLETED,
            executed=True,
            exit_code=0,
            stdout="ok\n",
            stderr="",
            container_name="secenv-test-1234",
        )


def test_docker_run_command_enforces_hardening_flags(tmp_path: Path) -> None:
    runner = DockerRunner()
    profile = IsolationProfile()
    ws = tmp_path / "research-bot"
    ws.mkdir()

    cmd = runner.build_run_command(
        workspace_host_path=ws,
        command_args=["python3", "/workspace/analyze.py"],
        container_name="secenv-research-bot-deadbeef",
        profile=profile,
    )

    assert cmd[:4] == ["docker", "run", "--rm", "--init"]
    assert "10001:10001" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "none" in cmd
    assert "256m" in cmd
    assert "64" in cmd
    assert any(arg.startswith("/tmp:rw,noexec,nosuid,nodev,size=64m") for arg in cmd)
    assert any(arg.endswith(",dst=/workspace") for arg in cmd)
    assert cmd[-3:] == ["secured-env-agent:latest", "python3", "/workspace/analyze.py"]


def test_workspace_manager_isolates_and_blocks_escapes(tmp_path: Path) -> None:
    mgr = WorkspaceManager(tmp_path)
    written = mgr.write_file("research-bot", "/workspace/src/main.py", "print('hello')\n")
    assert written.is_relative_to(tmp_path / "research-bot")
    assert mgr.read_file("research-bot", "src/main.py") == "print('hello')\n"

    for bad_agent in ("../escape", "bot/sub", ""):
        try:
            mgr.validate_agent_id(bad_agent)
            raise AssertionError(f"Expected UnsafeTargetError for {bad_agent!r}")
        except UnsafeTargetError:
            pass

    for bad_path in ("/workspace/../../etc/shadow", "C:/Users/Owner/secret.txt", "/workspace"):
        try:
            mgr.resolve_workspace_file("research-bot", bad_path)
            raise AssertionError(f"Expected UnsafeTargetError for {bad_path!r}")
        except UnsafeTargetError:
            pass


def test_sandbox_service_blocks_denied_and_approval_commands_before_docker(tmp_path: Path) -> None:
    fake_runner = FakeDockerRunner()
    service = SandboxService(
        permission_service=PermissionService(Settings()),
        workspace_manager=WorkspaceManager(tmp_path),
        docker_runner=fake_runner,
    )

    denied = service.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="cat /etc/shadow")
    )
    assert denied.status == ExecutionStatus.DENIED_BY_POLICY
    assert denied.executed is False
    assert denied.policy_decision.decision == Decision.DENY

    chained = service.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="python /workspace/a.py && sudo id")
    )
    assert chained.status == ExecutionStatus.DENIED_BY_POLICY
    assert chained.executed is False

    approval = service.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="pip install pandas")
    )
    assert approval.status == ExecutionStatus.APPROVAL_REQUIRED
    assert approval.executed is False
    assert approval.policy_decision.decision == Decision.REQUIRE_APPROVAL

    assert len(fake_runner.calls) == 0


def test_sandbox_service_runs_allowed_command_and_gates_files(tmp_path: Path) -> None:
    fake_runner = FakeDockerRunner()
    service = SandboxService(
        permission_service=PermissionService(Settings()),
        workspace_manager=WorkspaceManager(tmp_path),
        docker_runner=fake_runner,
    )

    write_ok = service.write_workspace_file(
        SandboxFileWriteRequest(
            agent_id="research-bot",
            path="/workspace/app.py",
            content="print('inside sandbox')\n",
        )
    )
    assert write_ok.success is True

    write_bad = service.write_workspace_file(
        SandboxFileWriteRequest(
            agent_id="research-bot",
            path="/workspace/.env",
            content="API_KEY=leak\n",
        )
    )
    assert write_bad.success is False
    assert write_bad.policy_decision.decision == Decision.DENY

    read_ok = service.read_workspace_file(
        SandboxFileReadRequest(agent_id="research-bot", path="/workspace/app.py")
    )
    assert read_ok.success is True
    assert "inside sandbox" in (read_ok.content or "")

    exec_res = service.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="python3 /workspace/app.py")
    )
    assert exec_res.status == ExecutionStatus.COMPLETED
    assert exec_res.executed is True
    assert exec_res.exit_code == 0
    assert len(fake_runner.calls) == 1


def test_docker_runner_kills_container_on_timeout(tmp_path: Path, monkeypatch) -> None:
    runner = DockerRunner()
    removed: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        if cmd[1] == "run":
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=2, output=b"partial", stderr=b"")
        removed.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    outcome = runner.run_command(
        agent_id="research-bot",
        workspace_host_path=tmp_path,
        command="python3 /workspace/loop.py",
        profile=IsolationProfile(),
        timeout_seconds=2,
    )
    assert outcome.status == ExecutionStatus.TIMED_OUT
    assert outcome.executed is True
    assert outcome.stdout == "partial"
    assert len(removed) == 1
    assert removed[0][:3] == ["docker", "rm", "-f"]


def test_fastapi_sandbox_routes_and_handlers(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            environment="testing",
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
        )
    )
    paths = set(app.openapi()["paths"].keys())
    assert "/api/v1/sandbox/profile" in paths
    assert "/api/v1/sandbox/execute" in paths
    assert "/api/v1/sandbox/files/write" in paths
    assert "/api/v1/sandbox/files/read" in paths

    service: SandboxService = app.state.sandbox_service
    profile = get_isolation_profile(service=service)
    assert profile.read_only_root is True
    assert profile.drop_all_capabilities is True

    denied = execute_in_sandbox(
        SandboxCommandRequest(agent_id="research-bot", command="sudo id"),
        service=service,
    )
    assert denied.status == ExecutionStatus.DENIED_BY_POLICY

    write_res = write_sandbox_file(
        SandboxFileWriteRequest(
            agent_id="research-bot",
            path="/workspace/hello.py",
            content="print(42)\n",
        ),
        service=service,
    )
    assert write_res.success is True
    read_res = read_sandbox_file(
        SandboxFileReadRequest(agent_id="research-bot", path="/workspace/hello.py"),
        service=service,
    )
    assert read_res.content == "print(42)\n"
