"""FastAPI endpoints for querying persistent audit records and security incidents."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from audit.models import (
    AuditClassification,
    AuditIntegrityResult,
    AuditRecord,
    AuditSummary,
    IncidentRecord,
    IncidentStatus,
    IncidentStatusUpdate,
)
from backend.services.audit_service import AuditService
from security.permission_engine.models import RiskLevel


router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


def get_audit_service(request: Request) -> AuditService:
    """Resolve the active AuditService from FastAPI app state."""
    return request.app.state.audit_service


@router.get("/events", response_model=list[AuditRecord])
def list_audit_events(
    agent_id: Annotated[str | None, Query()] = None,
    classification: Annotated[AuditClassification | None, Query()] = None,
    risk_level: Annotated[RiskLevel | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    service: AuditService = Depends(get_audit_service),
) -> list[AuditRecord]:
    """Query structured audit records newest-first."""
    return service.query_events(
        agent_id=agent_id,
        classification=classification,
        risk_level=risk_level,
        limit=limit,
    )


@router.get("/incidents", response_model=list[IncidentRecord])
def list_audit_incidents(
    agent_id: Annotated[str | None, Query()] = None,
    incident_status: Annotated[IncidentStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    service: AuditService = Depends(get_audit_service),
) -> list[IncidentRecord]:
    """List escalated security incidents."""
    return service.list_incidents(agent_id=agent_id, status=incident_status, limit=limit)


@router.post("/incidents/{incident_id}/status", response_model=IncidentRecord)
def update_audit_incident(
    incident_id: str,
    payload: IncidentStatusUpdate,
    service: AuditService = Depends(get_audit_service),
) -> IncidentRecord:
    """Update investigation status and notes for a security incident."""
    updated = service.update_incident_status(
        incident_id=incident_id,
        status=payload.status,
        notes=payload.notes,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return updated


@router.get("/integrity", response_model=AuditIntegrityResult)
def verify_audit_integrity(
    service: AuditService = Depends(get_audit_service),
) -> AuditIntegrityResult:
    """Verify the SHA-256 hash chain across all stored audit records."""
    return service.verify_integrity()


@router.get("/summary", response_model=AuditSummary)
def get_audit_summary(
    service: AuditService = Depends(get_audit_service),
) -> AuditSummary:
    """Return real persisted event and incident counts from the audit database."""
    return service.get_summary()
