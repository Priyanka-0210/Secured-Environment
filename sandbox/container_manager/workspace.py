"""Isolated per-agent host workspace management for Secured_Environment."""

import os
from pathlib import Path
import re

from security.permission_engine.path_utils import (
    UnsafeTargetError,
    is_within_workspace,
    normalize_path_target,
)

_SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

class WorkspaceManager:
    """Manages strictly scoped per-agent workspace directories on the host."""

    def __init__(self, base_dir: str | Path) -> None:
        self._base_dir = Path(base_dir).resolve()
        self._base_dir.mkdir(parents=True, exist_ok=True)

    @property
    def base_dir(self) -> Path:
        """Return the resolved host base directory for agent workspaces."""
        return self._base_dir

    def validate_agent_id(self, agent_id: str) -> str:
        """Ensure agent_id is safe to use as a single directory segment."""
        if not _SAFE_AGENT_ID_RE.match(agent_id):
            raise UnsafeTargetError(f"Unsafe agent_id for workspace path: {agent_id!r}")
        return agent_id

    def ensure_agent_workspace(self, agent_id: str) -> Path:
        """Create and return the isolated host workspace directory for an agent."""
        safe_id = self.validate_agent_id(agent_id)
        agent_dir = (self._base_dir / safe_id).resolve()
        if not agent_dir.is_relative_to(self._base_dir):
            raise UnsafeTargetError("Resolved agent workspace escapes base directory.")
        agent_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir = agent_dir / "tmp"
        tmp_dir.mkdir(exist_ok=True)
        os.chmod(agent_dir, 0o777)
        os.chmod(tmp_dir, 0o777)
        return agent_dir

    def resolve_workspace_file(
        self,
        agent_id: str,
        target_path: str,
        container_workspace: str = "/workspace",
    ) -> Path:
        """Map an approved container workspace path to a safe host file path."""
        agent_dir = self.ensure_agent_workspace(agent_id)
        normalized = normalize_path_target(target_path, container_workspace)
        if not is_within_workspace(normalized, container_workspace):
            raise UnsafeTargetError(f"Path '{normalized}' is outside '{container_workspace}'.")

        ws_prefix = container_workspace.rstrip("/")
        rel_str = normalized[len(ws_prefix) :].lstrip("/")
        if not rel_str:
            raise UnsafeTargetError("Target path must refer to a file inside the workspace.")

        host_path = (agent_dir / rel_str).resolve()
        if not host_path.is_relative_to(agent_dir):
            raise UnsafeTargetError("Resolved host path escapes agent workspace.")
        return host_path

    def write_file(
        self,
        agent_id: str,
        target_path: str,
        content: str,
        container_workspace: str = "/workspace",
    ) -> Path:
        """Write UTF-8 text into a validated path inside the agent's workspace."""
        host_path = self.resolve_workspace_file(agent_id, target_path, container_workspace)
        host_path.parent.mkdir(parents=True, exist_ok=True)
        host_path.write_text(content, encoding="utf-8")
        return host_path

    def read_file(
        self,
        agent_id: str,
        target_path: str,
        container_workspace: str = "/workspace",
    ) -> str:
        """Read UTF-8 text from a validated path inside the agent's workspace."""
        host_path = self.resolve_workspace_file(agent_id, target_path, container_workspace)
        return host_path.read_text(encoding="utf-8")

    def list_files(
        self,
        agent_id: str,
        container_workspace: str = "/workspace",
    ) -> list[dict[str, object]]:
        """List real files currently inside the agent's isolated workspace."""
        safe_id = self.validate_agent_id(agent_id)
        agent_dir = (self._base_dir / safe_id).resolve()
        if not agent_dir.exists():
            return []
        ws_prefix = container_workspace.rstrip("/")
        items: list[dict[str, object]] = []
        for path in sorted(agent_dir.rglob("*")):
            if path.is_file():
                rel = path.relative_to(agent_dir).as_posix()
                items.append(
                    {
                        "path": f"{ws_prefix}/{rel}",
                        "size_bytes": path.stat().st_size,
                    }
                )
        return items
