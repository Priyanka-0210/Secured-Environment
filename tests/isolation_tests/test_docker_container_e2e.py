"""Real Docker container isolation tests (run inside Ubuntu WSL2 with Docker)."""

import json
from pathlib import Path

import pytest

from backend.config import Settings
from backend.services.permission_service import PermissionService
from backend.services.sandbox_service import SandboxService
from sandbox.container_manager.docker_runner import DockerRunner
from sandbox.container_manager.workspace import WorkspaceManager
from sandbox.isolation.models import (
    ExecutionStatus,
    SandboxCommandRequest,
    SandboxFileReadRequest,
    SandboxFileWriteRequest,
)


pytestmark = pytest.mark.docker


@pytest.fixture(scope="module")
def built_agent_image() -> str:
    runner = DockerRunner()
    dockerfile = Path("sandbox/Dockerfile.agent")
    if not runner.image_exists("secured-env-agent:latest"):
        ok, output = runner.build_agent_image(dockerfile, "secured-env-agent:latest")
        assert ok, f"Failed to build sandbox image:\n{output}"
    return "secured-env-agent:latest"


def test_real_container_executes_approved_script_and_enforces_boundaries(
    tmp_path: Path, built_agent_image: str
) -> None:
    service = SandboxService(
        permission_service=PermissionService(Settings(sandbox_image=built_agent_image)),
        settings=Settings(sandbox_image=built_agent_image),
        workspace_manager=WorkspaceManager(tmp_path),
    )

    script = """
import json
import os
import socket
from pathlib import Path

report = {
    "uid": os.getuid(),
    "gid": os.getgid(),
    "ro_root_blocked": False,
    "network_blocked": False,
}

try:
    Path("/etc/escape_test").write_text("x")
except OSError:
    report["ro_root_blocked"] = True

try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)
    sock.connect(("1.1.1.1", 80))
    sock.close()
except OSError:
    report["network_blocked"] = True

Path("/workspace/results.json").write_text(json.dumps(report))
print("VERIFIED")
""".strip()

    write_res = service.write_workspace_file(
        SandboxFileWriteRequest(
            agent_id="research-bot",
            path="/workspace/verify_boundaries.py",
            content=script,
        )
    )
    assert write_res.success is True

    exec_res = service.execute_command(
        SandboxCommandRequest(
            agent_id="research-bot",
            command="python3 /workspace/verify_boundaries.py",
        )
    )
    assert exec_res.status == ExecutionStatus.COMPLETED, exec_res.stderr or exec_res.error
    assert "VERIFIED" in exec_res.stdout

    read_res = service.read_workspace_file(
        SandboxFileReadRequest(agent_id="research-bot", path="/workspace/results.json")
    )
    assert read_res.success is True
    report = json.loads(read_res.content or "{}")
    assert report["uid"] == 10001
    assert report["gid"] == 10001
    assert report["ro_root_blocked"] is True
    assert report["network_blocked"] is True


def test_real_container_timeout_terminates_runaway_script(
    tmp_path: Path, built_agent_image: str
) -> None:
    service = SandboxService(
        permission_service=PermissionService(Settings(sandbox_image=built_agent_image)),
        settings=Settings(sandbox_image=built_agent_image),
        workspace_manager=WorkspaceManager(tmp_path),
    )
    service.write_workspace_file(
        SandboxFileWriteRequest(
            agent_id="research-bot",
            path="/workspace/runaway.py",
            content="import time\ntime.sleep(30)\n",
        )
    )

    exec_res = service.execute_command(
        SandboxCommandRequest(
            agent_id="research-bot",
            command="python3 /workspace/runaway.py",
            timeout_seconds=2,
        )
    )
    assert exec_res.status == ExecutionStatus.TIMED_OUT
    assert exec_res.executed is True
