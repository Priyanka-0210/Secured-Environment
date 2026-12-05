"""Data models for the Secured_Environment Approval Gateway."""

from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, Field

from security.permission_engine.models import ActionType, RiskLevel


class ApprovalStatus(str, Enum):
    """Lifecycle states of a host-authorized approval request."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENY"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"
    REVOKED = "REVOKED"


class ApprovalRecord(BaseModel):
    """Public metadata for an approval request (never holds host passwords or raw tokens)."""

    approval_id: str = Field(default_factory=lambda: f"apr-{uuid4().hex[:10]}")
    agent_id: str
    action: ActionType
    target: str
    normalized_target: str
    risk_level: RiskLevel
    reason: str
    justification: str | None = None
    status: ApprovalStatus = ApprovalStatus.PENDING
    attempts_used: int = 0
    max_attempts: int = 3
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime
    decided_at: datetime | None = None
    consumed_at: datetime | None = None
    operator_note: str = ""


class ApprovalDecisionInput(BaseModel):
    """Host operator authentication and decision payload."""

    approve: bool
    password: str = Field(..., min_length=1, max_length=256)
    note: str = Field(default="", max_length=512)


class ApprovalDecisionOutcome(BaseModel):
    """Result of processing a host approval decision."""

    record: ApprovalRecord
    approval_token: str | None = None
    message: str


class ApprovalConsumeInput(BaseModel):
    """Request to validate and consume a scoped one-time approval token."""

    approval_id: str
    approval_token: str
    agent_id: str
    action: ActionType
    target: str
