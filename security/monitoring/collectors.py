"""Independent runtime telemetry collectors for Secured_Environment."""

import os
from pathlib import Path
import subprocess

from security.monitoring.models import FileChange, WorkspaceSnapshot


def capture_workspace_snapshot(
    host_workspace: Path,
    container_workspace: str = "/workspace",
) -> WorkspaceSnapshot:
    """Capture a host-side file state snapshot of an agent's workspace."""
    files: dict[str, tuple[int, int]] = {}
    root = host_workspace.resolve()
    ws_prefix = container_workspace.rstrip("/")

    if not root.exists():
        return WorkspaceSnapshot(files=files)

    for dirpath, _, filenames in os.walk(root):
        current_dir = Path(dirpath)
        for filename in filenames:
            full_path = current_dir / filename
            try:
                stat = full_path.stat()
            except OSError:
                continue
            rel = full_path.relative_to(root).as_posix()
            container_path = f"{ws_prefix}/{rel}"
            files[container_path] = (stat.st_size, stat.st_mtime_ns)

    return WorkspaceSnapshot(files=files)


def diff_workspace_snapshots(
    before: WorkspaceSnapshot,
    after: WorkspaceSnapshot,
) -> list[FileChange]:
    """Compare two host-side workspace snapshots and return observed file mutations."""
    changes: list[FileChange] = []

    for path, (size_after, mtime_after) in sorted(after.files.items()):
        if path not in before.files:
            changes.append(
                FileChange(
                    change_type="created",
                    container_path=path,
                    size_bytes=size_after,
                )
            )
        else:
            size_before, mtime_before = before.files[path]
            if (size_after, mtime_after) != (size_before, mtime_before):
                changes.append(
                    FileChange(
                        change_type="modified",
                        container_path=path,
                        size_bytes=size_after,
                    )
                )

    for path in sorted(before.files.keys()):
        if path not in after.files:
            changes.append(
                FileChange(
                    change_type="deleted",
                    container_path=path,
                    size_bytes=None,
                )
            )

    return changes


class DockerTelemetryCollector:
    """Queries Docker daemon telemetry independently of sandboxed agents."""

    def __init__(self, docker_binary: str = "docker") -> None:
        self._docker_binary = docker_binary

    def list_running_sandbox_containers(self) -> list[str]:
        """Return currently running Secured_Environment container names."""
        try:
            result = subprocess.run(
                [
                    self._docker_binary,
                    "ps",
                    "--filter",
                    "name=secenv-",
                    "--format",
                    "{{.Names}}",
                ],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            if result.returncode != 0:
                return []
            return [line.strip() for line in result.stdout.splitlines() if line.strip()]
        except Exception:
            return []
