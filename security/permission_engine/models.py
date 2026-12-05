"""Data models for the Secured_Environment Permission Engine."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Decision(str, Enum):
    """Authorization outcome returned by the Permission Engine."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskLevel(str, Enum):
    """Security risk classification for an evaluated action."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ActionType(str, Enum):
    """Supported agent action categories."""

    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    COMMAND_EXECUTE = "command_execute"
    PACKAGE_INSTALL = "package_install"
    NETWORK_ACCESS = "network_access"
    CONFIG_MODIFY = "config_modify"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CREDENTIAL_ACCESS = "credential_access"


class AgentProfile(BaseModel):
    """Identity and capability boundaries assigned to an autonomous agent."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=128)
    role: str = Field(default="autonomous_agent", min_length=1, max_length=64)
    workspace_root: str = Field(default="/workspace", min_length=1)
    allowed_actions: list[ActionType] = Field(default_factory=list)
    blocked_paths: list[str] = Field(default_factory=list)
    approved_packages: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    active: bool = True

    @field_validator("agent_id")
    @classmethod
    def _strip_agent_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("agent_id must not be blank")
        return cleaned


class ActionRequest(BaseModel):
    """Structured action request submitted for independent policy evaluation."""

    agent_id: str = Field(..., min_length=1, max_length=64)
    action: ActionType
    target: str = Field(..., min_length=1, max_length=2048)
    parameters: dict[str, Any] = Field(default_factory=dict)
    justification: str | None = Field(default=None, max_length=512)


class PolicyRule(BaseModel):
    """Single deterministic rule evaluated by the Permission Engine."""

    rule_id: str = Field(..., min_length=1, max_length=64)
    description: str = Field(..., min_length=1, max_length=256)
    effect: Decision
    actions: list[ActionType] = Field(..., min_length=1)
    target_patterns: list[str] = Field(..., min_length=1)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    priority: int = Field(default=100, ge=0, le=10000)
    reason: str = Field(..., min_length=1, max_length=512)


class PolicyDecision(BaseModel):
    """Immutable authorization decision produced by the Permission Engine."""

    agent_id: str
    action: ActionType
    target: str
    normalized_target: str
    decision: Decision
    allowed: bool
    requires_approval: bool
    risk_level: RiskLevel
    matched_rule_id: str
    reason: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
