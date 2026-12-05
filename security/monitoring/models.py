"""Data models for Secured_Environment runtime activity monitoring."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from security.permission_engine.models import Decision, RiskLevel

class EventCategory(str, Enum):
    """High-level classification of observed runtime events."""

    POLICY_CHECK = "policy_check"
    PROCESS = "process"
    FILESYSTEM = "filesystem"
    NETWORK = "network"
    RESOURCE = "resource"
    SECURITY_VIOLATION = "security_violation"
    SYSTEM_HEALTH = "system_health"

class EventSource(str, Enum):
    """Origin of the observed telemetry (never self-reported by the agent)."""

    CONTROL_PLANE = "control_plane"
    DOCKER_RUNTIME = "docker_runtime"
    WORKSPACE_DIFF = "workspace_diff"
    OS_AUDIT = "os_audit"

class RuntimeEvent(BaseModel):
    """Single immutable runtime event recorded by the Monitoring Engine."""

    event_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_id: str
    category: EventCategory
    source: EventSource
    action: str
    target: str
    outcome: str
    risk_level: RiskLevel = RiskLevel.LOW
    violation: bool = False
    policy_decision: Decision | None = None
    rule_id: str | None = None
    container_name: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)

class SecurityAlert(BaseModel):
    """Alert raised when observed activity violates policy or tampers with controls."""

    alert_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_id: str
    severity: RiskLevel
    title: str
    description: str
    target: str
    event_id: str
    rule_id: str | None = None
    resolved: bool = False

class WorkspaceSnapshot(BaseModel):
    """Host-side file state snapshot of an agent's isolated workspace."""

    captured_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    files: dict[str, tuple[int, int]] = Field(default_factory=dict)

class FileChange(BaseModel):
    """Observed filesystem mutation inside an agent's isolated workspace."""

    change_type: str
    container_path: str
    size_bytes: int | None = None

class MonitoringSummary(BaseModel):
    """Aggregated monitoring status and counts for the control plane."""

    healthy: bool = True
    total_events: int
    total_violations: int
    open_alerts: int
    events_by_category: dict[str, int] = Field(default_factory=dict)
