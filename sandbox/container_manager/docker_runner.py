"""Hardened Docker execution runner for Secured_Environment."""

from dataclasses import dataclass
from pathlib import Path
import shlex
import subprocess
from uuid import uuid4

from sandbox.isolation.models import ExecutionStatus, IsolationProfile


@dataclass(frozen=True)
class ContainerRunOutcome:
    """Low-level container execution result before policy/API wrapping."""

    status: ExecutionStatus
    executed: bool
    exit_code: int | None
    stdout: str
    stderr: str
    container_name: str
    error: str | None = None


class DockerRunner:
    """Builds and runs hardened, ephemeral Docker containers for agent commands."""

    def __init__(self, docker_binary: str = "docker") -> None:
        self._docker_binary = docker_binary

    def parse_command(self, command: str) -> list[str]:
        """Split a validated command string into argv tokens without shell expansion."""
        tokens = shlex.split(command)
        if not tokens:
            raise ValueError("Command must not be empty.")
        return tokens

    def build_run_command(
        self,
        *,
        workspace_host_path: Path,
        command_args: list[str],
        container_name: str,
        profile: IsolationProfile,
    ) -> list[str]:
        """Construct an explicit, hardened `docker run` argument list."""
        if not command_args:
            raise ValueError("command_args must not be empty.")

        cmd: list[str] = [
            self._docker_binary,
            "run",
            "--rm",
            "--init",
            "--name",
            container_name,
            "--user",
            f"{profile.user_id}:{profile.group_id}",
            "--network",
            profile.network_mode.value,
            "--memory",
            profile.limits.memory_flag,
            "--memory-swap",
            profile.limits.memory_flag,
            "--cpus",
            profile.limits.cpus_flag,
            "--pids-limit",
            str(profile.limits.pids_limit),
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,nodev,size={profile.limits.tmpfs_size_mb}m",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "PYTHONUNBUFFERED=1",
            "--env",
            "HOME=/tmp",
            "--mount",
            f"type=bind,src={workspace_host_path.resolve()},dst={profile.container_workspace}",
            "--workdir",
            profile.container_workspace,
        ]

        if profile.runtime:
            cmd.extend(["--runtime", profile.runtime])
        if profile.read_only_root:
            cmd.append("--read-only")
        if profile.drop_all_capabilities:
            cmd.append("--cap-drop=ALL")
        if profile.no_new_privileges:
            cmd.append("--security-opt=no-new-privileges:true")
        if profile.seccomp_profile and Path(profile.seccomp_profile).is_file():
            cmd.append(f"--security-opt=seccomp={Path(profile.seccomp_profile).resolve()}")

        cmd.append(profile.image)
        cmd.extend(command_args)
        return cmd

    def run_command(
        self,
        *,
        agent_id: str,
        workspace_host_path: Path,
        command: str,
        profile: IsolationProfile,
        timeout_seconds: int | None = None,
    ) -> ContainerRunOutcome:
        """Execute command inside an isolated container and enforce wall-clock timeout."""
        container_name = f"secenv-{agent_id}-{uuid4().hex[:8]}"
        effective_timeout = timeout_seconds or profile.limits.timeout_seconds

        try:
            command_args = self.parse_command(command)
            docker_cmd = self.build_run_command(
                workspace_host_path=workspace_host_path,
                command_args=command_args,
                container_name=container_name,
                profile=profile,
            )
        except ValueError as exc:
            return ContainerRunOutcome(
                status=ExecutionStatus.EXECUTION_ERROR,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                container_name=container_name,
                error=f"Invalid command syntax: {exc}",
            )

        try:
            completed = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                shell=False,
            )
            status = (
                ExecutionStatus.COMPLETED
                if completed.returncode == 0
                else ExecutionStatus.COMMAND_FAILED
            )
            return ContainerRunOutcome(
                status=status,
                executed=True,
                exit_code=completed.returncode,
                stdout=completed.stdout,
                stderr=completed.stderr,
                container_name=container_name,
            )
        except subprocess.TimeoutExpired as exc:
            self._force_remove_container(container_name)
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return ContainerRunOutcome(
                status=ExecutionStatus.TIMED_OUT,
                executed=True,
                exit_code=None,
                stdout=stdout,
                stderr=stderr,
                container_name=container_name,
                error=f"Execution exceeded {effective_timeout}s timeout and container was terminated.",
            )
        except FileNotFoundError:
            return ContainerRunOutcome(
                status=ExecutionStatus.EXECUTION_ERROR,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                container_name=container_name,
                error=f"Docker binary '{self._docker_binary}' not found.",
            )
        except Exception as exc:
            self._force_remove_container(container_name)
            return ContainerRunOutcome(
                status=ExecutionStatus.EXECUTION_ERROR,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                container_name=container_name,
                error=f"Unexpected execution failure: {exc}",
            )

    def _force_remove_container(self, container_name: str) -> None:
        """Best-effort cleanup if a container timed out or aborted mid-run."""
        try:
            subprocess.run(
                [self._docker_binary, "rm", "-f", container_name],
                capture_output=True,
                text=True,
                timeout=10,
                shell=False,
            )
        except Exception:
            pass

    def build_agent_image(self, dockerfile_path: Path, tag: str = "secured-env-agent:latest") -> tuple[bool, str]:
        """Build the hardened agent container image from Dockerfile.agent."""
        result = subprocess.run(
            [
                self._docker_binary,
                "build",
                "-f",
                str(dockerfile_path),
                "-t",
                tag,
                str(dockerfile_path.parent),
            ],
            capture_output=True,
            text=True,
            shell=False,
        )
        output = (result.stdout + "\n" + result.stderr).strip()
        return result.returncode == 0, output

    def kill_agent_containers(self, agent_id: str) -> list[str]:
        """Force-kill and remove any running containers belonging to agent_id."""
        prefix = f"secenv-{agent_id}-"
        try:
            ps = subprocess.run(
                [self._docker_binary, "ps", "-q", "--filter", f"name={prefix}"],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            if ps.returncode != 0:
                return []
            container_ids = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
            if container_ids:
                subprocess.run(
                    [self._docker_binary, "rm", "-f", *container_ids],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    shell=False,
                )
            return container_ids
        except Exception:
            return []

    def image_exists(self, tag: str = "secured-env-agent:latest") -> bool:
        """Return True if the target Docker image exists locally."""
        try:
            result = subprocess.run(
                [self._docker_binary, "image", "inspect", tag],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            return result.returncode == 0
        except Exception:
            return False
