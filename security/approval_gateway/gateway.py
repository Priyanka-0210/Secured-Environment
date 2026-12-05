"""Host-side password verification, expiry, attempt limits, and replay-proof approvals."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import secrets
import threading
from typing import Callable

from security.approval_gateway.models import (
    ApprovalDecisionOutcome,
    ApprovalRecord,
    ApprovalStatus,
)
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import ActionRequest, ActionType, Decision


class ApprovalError(Exception):
    """Base error for Approval Gateway rejections."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class HostPasswordVerifier:
    """PBKDF2-HMAC-SHA256 host password verifier (salt + constant-time compare)."""

    def __init__(self, plaintext_password: str, *, iterations: int = 120_000) -> None:
        self._configured = bool(plaintext_password)
        self._iterations = iterations
        self._salt = os.urandom(16)
        secret_bytes = plaintext_password.encode("utf-8") if self._configured else os.urandom(32)
        self._digest = hashlib.pbkdf2_hmac(
            "sha256",
            secret_bytes,
            self._salt,
            self._iterations,
        )

    def verify(self, candidate: str) -> bool:
        """Verify candidate password in constant time without storing plaintext."""
        if not self._configured or not candidate:
            return False
        candidate_digest = hashlib.pbkdf2_hmac(
            "sha256",
            candidate.encode("utf-8"),
            self._salt,
            self._iterations,
        )
        return hmac.compare_digest(candidate_digest, self._digest)


class ApprovalGateway:
    """Manages human-in-the-loop approvals with expiry, attempt caps, and replay protection."""

    def __init__(
        self,
        *,
        permission_engine: PermissionEngine,
        host_password: str,
        ttl_seconds: int = 300,
        max_attempts: int = 3,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._permission_engine = permission_engine
        self._verifier = HostPasswordVerifier(host_password)
        self._ttl_seconds = ttl_seconds
        self._max_attempts = max_attempts
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._records: dict[str, ApprovalRecord] = {}
        self._token_hashes: dict[str, str] = {}

    def request_approval(self, request: ActionRequest) -> ApprovalRecord:
        """Create a pending approval only if PermissionEngine says REQUIRE_APPROVAL."""
        decision = self._permission_engine.evaluate(request)
        if decision.decision == Decision.DENY:
            raise ApprovalError(
                f"Action denied by policy and is NOT eligible for approval: {decision.reason}",
                status_code=403,
            )
        if decision.decision == Decision.ALLOW:
            raise ApprovalError(
                "Action is already permitted by policy; approval is not required.",
                status_code=409,
            )

        now = self._clock()
        record = ApprovalRecord(
            agent_id=request.agent_id,
            action=request.action,
            target=request.target,
            normalized_target=decision.normalized_target,
            risk_level=decision.risk_level,
            reason=decision.reason,
            justification=request.justification,
            status=ApprovalStatus.PENDING,
            max_attempts=self._max_attempts,
            created_at=now,
            expires_at=now + timedelta(seconds=self._ttl_seconds),
        )
        with self._lock:
            self._records[record.approval_id] = record
        return record.model_copy()

    def decide(
        self,
        approval_id: str,
        *,
        approve: bool,
        password: str,
        note: str = "",
    ) -> ApprovalDecisionOutcome:
        """Authenticate host operator and approve or deny a pending request."""
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalError(f"Approval request '{approval_id}' not found.", status_code=404)

            self._expire_if_needed(record, now)
            if record.status != ApprovalStatus.PENDING:
                raise ApprovalError(
                    f"Approval request '{approval_id}' is in state '{record.status.value}' and cannot be decided.",
                    status_code=409 if record.status != ApprovalStatus.EXPIRED else 410,
                )

            if not self._verifier.verify(password):
                record.attempts_used += 1
                if record.attempts_used >= record.max_attempts:
                    record.status = ApprovalStatus.DENIED
                    record.decided_at = now
                    record.operator_note = "Auto-denied after exceeding max authentication attempts."
                    raise ApprovalError(
                        "Invalid host password; maximum attempts exceeded and request has been denied.",
                        status_code=403,
                    )
                remaining = record.max_attempts - record.attempts_used
                raise ApprovalError(
                    f"Invalid host password. {remaining} attempt(s) remaining.",
                    status_code=401,
                )

            record.decided_at = now
            record.operator_note = note
            if not approve:
                record.status = ApprovalStatus.DENIED
                return ApprovalDecisionOutcome(
                    record=record.model_copy(),
                    approval_token=None,
                    message="Approval request explicitly denied by host operator.",
                )

            raw_token = secrets.token_urlsafe(32)
            self._token_hashes[approval_id] = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
            record.status = ApprovalStatus.APPROVED
            return ApprovalDecisionOutcome(
                record=record.model_copy(),
                approval_token=raw_token,
                message="Approval granted; token is single-use and scoped to this exact operation.",
            )

    def consume_approval(
        self,
        *,
        approval_id: str,
        approval_token: str,
        agent_id: str,
        action: ActionType,
        normalized_target: str,
    ) -> ApprovalRecord:
        """Validate scope, expiry, and token once, then mark CONSUMED to prevent replay."""
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalError(f"Approval '{approval_id}' not found.", status_code=404)

            self._expire_if_needed(record, now)

            if record.status == ApprovalStatus.CONSUMED:
                raise ApprovalError("Approval token has already been consumed (replay blocked).", status_code=409)
            if record.status == ApprovalStatus.EXPIRED:
                raise ApprovalError("Approval has expired.", status_code=410)
            if record.status != ApprovalStatus.APPROVED:
                raise ApprovalError(f"Approval is not active (status={record.status.value}).", status_code=403)

            expected_hash = self._token_hashes.get(approval_id, "")
            provided_hash = hashlib.sha256(approval_token.encode("utf-8")).hexdigest()
            if not expected_hash or not hmac.compare_digest(provided_hash, expected_hash):
                raise ApprovalError("Invalid approval token.", status_code=403)

            if (
                record.agent_id != agent_id
                or record.action != action
                or record.normalized_target != normalized_target
            ):
                raise ApprovalError(
                    "Approval token scope does not match requested agent, action, or target.",
                    status_code=403,
                )

            record.status = ApprovalStatus.CONSUMED
            record.consumed_at = now
            self._token_hashes.pop(approval_id, None)
            return record.model_copy()

    def revoke_approval(self, approval_id: str, reason: str = "Emergency revoked by host operator.") -> ApprovalRecord:
        """Immediately revoke a pending or approved request."""
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalError(f"Approval '{approval_id}' not found.", status_code=404)
            if record.status in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}:
                record.status = ApprovalStatus.REVOKED
                record.decided_at = now
                record.operator_note = reason
                self._token_hashes.pop(approval_id, None)
            return record.model_copy()

    def revoke_all_for_agent(self, agent_id: str) -> int:
        """Emergency-revoke all pending or approved requests for a given agent."""
        now = self._clock()
        revoked_count = 0
        with self._lock:
            for approval_id, record in self._records.items():
                if record.agent_id == agent_id and record.status in {
                    ApprovalStatus.PENDING,
                    ApprovalStatus.APPROVED,
                }:
                    record.status = ApprovalStatus.REVOKED
                    record.decided_at = now
                    record.operator_note = "Revoked due to emergency agent termination."
                    self._token_hashes.pop(approval_id, None)
                    revoked_count += 1
        return revoked_count

    def list_requests(
        self,
        *,
        agent_id: str | None = None,
        status: ApprovalStatus | None = None,
    ) -> list[ApprovalRecord]:
        """List approval requests newest-first, updating any newly expired records."""
        now = self._clock()
        with self._lock:
            for record in self._records.values():
                self._expire_if_needed(record, now)
            items = [r.model_copy() for r in reversed(list(self._records.values()))]

        if agent_id is not None:
            items = [r for r in items if r.agent_id == agent_id]
        if status is not None:
            items = [r for r in items if r.status == status]
        return items

    def get_request(self, approval_id: str) -> ApprovalRecord | None:
        """Fetch a single approval record by ID."""
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return None
            self._expire_if_needed(record, now)
            return record.model_copy()

    @staticmethod
    def _expire_if_needed(record: ApprovalRecord, now: datetime) -> None:
        if record.status in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED} and now >= record.expires_at:
            record.status = ApprovalStatus.EXPIRED
