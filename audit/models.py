"""Models for persistent audit records and security incidents."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from security.permission_engine.models import RiskLevel


class AuditClassification(str, Enum):
    """Distinguishes routine activity from violations and security incidents."""

    ORDINARY = "ORDINARY"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    SECURITY_INCIDENT = "SECURITY_INCIDENT"


class IncidentStatus(str, Enum):
    """Investigation lifecycle state for escalated security incidents."""

    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"


class AuditRecord(BaseModel):
    """Tamper-evident persistent audit entry stored outside the agent sandbox."""

    seq: int | None = None
    event_id: str = Field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_id: str
    action: str
    target: str
    decision: str
    risk_level: RiskLevel
    classification: AuditClassification
    source: str
    reason: str
    container_name: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = ""
    record_hash: str = ""


class IncidentRecord(BaseModel):
    """Escalated security incident record for investigation and containment."""

    incident_id: str = Field(default_factory=lambda: f"inc-{uuid4().hex[:10]}")
    event_id: str
    agent_id: str
    severity: RiskLevel
    title: str
    description: str
    target: str
    status: IncidentStatus = IncidentStatus.OPEN
    notes: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IncidentStatusUpdate(BaseModel):
    """Request payload for updating a security incident status."""

    status: IncidentStatus
    notes: str = Field(default="", max_length=1024)


class AuditIntegrityResult(BaseModel):
    """Outcome of verifying the SHA-256 audit hash chain."""

    valid: bool
    checked_records: int
    broken_event_id: str | None = None
    message: str


class AuditSummary(BaseModel):
    """Real persisted counts from the SQLite audit and incident tables."""

    total_events: int
    ordinary_events: int
    policy_violations: int
    security_incidents: int
    open_incidents: int
