"""FastAPI endpoints for the host-side Approval Gateway."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.services.approval_service import ApprovalService
from security.approval_gateway.gateway import ApprovalError
from security.approval_gateway.models import (
    ApprovalConsumeInput,
    ApprovalDecisionInput,
    ApprovalDecisionOutcome,
    ApprovalRecord,
    ApprovalStatus,
)
from security.permission_engine.models import ActionRequest


router = APIRouter(prefix="/api/v1/approvals", tags=["approvals"])


def get_approval_service(request: Request) -> ApprovalService:
    """Resolve the active ApprovalService from FastAPI app state."""
    return request.app.state.approval_service


@router.post("/request", response_model=ApprovalRecord, status_code=status.HTTP_201_CREATED)
def create_approval_request(
    payload: ActionRequest,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Submit a sensitive eligible action request for host authorization."""
    try:
        return service.request_approval(payload)
    except ApprovalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("", response_model=list[ApprovalRecord])
def list_approvals(
    agent_id: Annotated[str | None, Query()] = None,
    approval_status: Annotated[ApprovalStatus | None, Query(alias="status")] = None,
    service: ApprovalService = Depends(get_approval_service),
) -> list[ApprovalRecord]:
    """List approval requests newest-first."""
    return service.list_requests(agent_id=agent_id, status=approval_status)


@router.get("/{approval_id}", response_model=ApprovalRecord)
def get_approval(
    approval_id: str,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Fetch a single approval request."""
    record = service.get_request(approval_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval '{approval_id}' not found.",
        )
    return record


@router.post("/{approval_id}/decide", response_model=ApprovalDecisionOutcome)
def decide_approval(
    approval_id: str,
    payload: ApprovalDecisionInput,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalDecisionOutcome:
    """Authenticate host operator via password and grant or deny an approval request."""
    try:
        return service.decide(approval_id, payload)
    except ApprovalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/{approval_id}/revoke", response_model=ApprovalRecord)
def revoke_approval(
    approval_id: str,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Immediately revoke a pending or approved authorization."""
    try:
        return service.revoke_approval(approval_id)
    except ApprovalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/verify-consume", response_model=ApprovalRecord)
def verify_and_consume_approval(
    payload: ApprovalConsumeInput,
    service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Verify and consume a one-time scoped approval token."""
    try:
        return service.verify_and_consume_request(payload)
    except ApprovalError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
