"""FastAPI endpoints for runtime activity monitoring and security alerts."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.services.monitoring_service import (
    MonitoringService,
    MonitorUnavailableError,
    OSEventIngestRequest,
)
from security.monitoring.models import (
    EventCategory,
    MonitoringSummary,
    RuntimeEvent,
    SecurityAlert,
)


router = APIRouter(prefix="/api/v1/monitoring", tags=["monitoring"])


def get_monitoring_service(request: Request) -> MonitoringService:
    """Resolve the active MonitoringService from FastAPI app state."""
    return request.app.state.monitoring_service


@router.get("/summary", response_model=MonitoringSummary)
def get_monitoring_summary(
    service: MonitoringService = Depends(get_monitoring_service),
) -> MonitoringSummary:
    """Return monitoring health, event counts, and open alert counts."""
    return service.get_summary()


@router.get("/events", response_model=list[RuntimeEvent])
def list_runtime_events(
    agent_id: Annotated[str | None, Query()] = None,
    category: Annotated[EventCategory | None, Query()] = None,
    violations_only: Annotated[bool, Query()] = False,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    service: MonitoringService = Depends(get_monitoring_service),
) -> list[RuntimeEvent]:
    """List recorded runtime events newest-first."""
    return service.list_events(
        agent_id=agent_id,
        category=category,
        violations_only=violations_only,
        limit=limit,
    )


@router.get("/alerts", response_model=list[SecurityAlert])
def list_security_alerts(
    agent_id: Annotated[str | None, Query()] = None,
    unresolved_only: Annotated[bool, Query()] = False,
    service: MonitoringService = Depends(get_monitoring_service),
) -> list[SecurityAlert]:
    """List raised security alerts."""
    return service.list_alerts(agent_id=agent_id, unresolved_only=unresolved_only)


@router.post("/alerts/{alert_id}/resolve", response_model=SecurityAlert)
def resolve_security_alert(
    alert_id: str,
    service: MonitoringService = Depends(get_monitoring_service),
) -> SecurityAlert:
    """Mark an alert as resolved."""
    alert = service.resolve_alert(alert_id)
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found.",
        )
    return alert


@router.post("/events/ingest", response_model=RuntimeEvent, status_code=status.HTTP_201_CREATED)
def ingest_os_event(
    payload: OSEventIngestRequest,
    service: MonitoringService = Depends(get_monitoring_service),
) -> RuntimeEvent:
    """Ingest an externally observed OS/network event and compare against policy."""
    try:
        return service.ingest_os_event(payload)
    except MonitorUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


@router.get("/containers", response_model=list[str])
def list_running_containers(
    service: MonitoringService = Depends(get_monitoring_service),
) -> list[str]:
    """List currently running Secured_Environment sandbox containers."""
    return service.list_running_containers()
