"""Isolation profile and execution result models for Secured_Environment."""

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from sandbox.resource_limits.limits import ResourceLimits
from security.permission_engine.models import PolicyDecision


class NetworkMode(str, Enum):
    """Supported container network isolation modes."""

    NONE = "none"


class ExecutionStatus(str, Enum):
    """Outcome status of a sandboxed execution request."""

    COMPLETED = "completed"
    COMMAND_FAILED = "command_failed"
    DENIED_BY_POLICY = "denied_by_policy"
    APPROVAL_REQUIRED = "approval_required"
    TIMED_OUT = "timed_out"
    EXECUTION_ERROR = "execution_error"


class IsolationProfile(BaseModel):
    """Container hardening settings enforced by the Isolation Orchestrator."""

    image: str = Field(default="secured-env-agent:latest", min_length=1)
    user_id: int = Field(default=10001, ge=1000)
    group_id: int = Field(default=10001, ge=1000)
    read_only_root: bool = True
    drop_all_capabilities: bool = True
    no_new_privileges: bool = True
    seccomp_profile: str | None = "security/policies/seccomp_agent.json"
    runtime: str | None = None
    network_mode: NetworkMode = NetworkMode.NONE
    container_workspace: str = "/workspace"
    limits: ResourceLimits = Field(default_factory=ResourceLimits)


class SandboxCommandRequest(BaseModel):
    """Request to run a command inside an agent's isolated container."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    command: str = Field(..., min_length=1, max_length=2048)
    timeout_seconds: int | None = Field(default=None, ge=1, le=300)
    justification: str | None = Field(default=None, max_length=512)
    approval_id: str | None = Field(default=None, max_length=64)
    approval_token: str | None = Field(default=None, max_length=256)


class SandboxFileWriteRequest(BaseModel):
    """Request to write a file into an agent's isolated workspace via control plane."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    path: str = Field(..., min_length=1, max_length=1024)
    content: str = Field(..., max_length=1_000_000)


class SandboxFileReadRequest(BaseModel):
    """Request to read a file from an agent's isolated workspace via control plane."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    path: str = Field(..., min_length=1, max_length=1024)


class ExecutionResult(BaseModel):
    """Structured outcome returned after policy check and sandbox execution."""

    agent_id: str
    command: str
    status: ExecutionStatus
    executed: bool
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    container_name: str | None = None
    approval_id: str | None = None
    policy_decision: PolicyDecision
    error: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
