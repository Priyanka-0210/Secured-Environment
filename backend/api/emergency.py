"""FastAPI endpoints for emergency agent termination and security hardening status."""

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.services.emergency_service import (
    EmergencyReactivateRequest,
    EmergencyService,
    EmergencyTerminateRequest,
    EmergencyTerminateResult,
    HardeningStatusResponse,
)


router = APIRouter(prefix="/api/v1/emergency", tags=["emergency"])


def get_emergency_service(request: Request) -> EmergencyService:
    """Resolve the active EmergencyService from FastAPI app state."""
    return request.app.state.emergency_service


@router.post("/agents/{agent_id}/terminate", response_model=EmergencyTerminateResult)
def terminate_agent(
    agent_id: str,
    payload: EmergencyTerminateRequest | None = None,
    service: EmergencyService = Depends(get_emergency_service),
) -> EmergencyTerminateResult:
    """Immediately suspend an agent, revoke approvals, and kill running containers."""
    reason = payload.reason if payload else "Emergency kill triggered by system owner."
    result = service.terminate_agent(agent_id, reason)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{agent_id}' not found.",
        )
    return result


@router.post("/agents/{agent_id}/reactivate")
def reactivate_agent(
    agent_id: str,
    payload: EmergencyReactivateRequest,
    service: EmergencyService = Depends(get_emergency_service),
) -> dict[str, str]:
    """Re-enable a suspended agent after verifying the host password."""
    ok, message = service.reactivate_agent(
        agent_id, password=payload.password, reason=payload.reason
    )
    if not ok:
        code = status.HTTP_404_NOT_FOUND if "not found" in message.lower() else status.HTTP_401_UNAUTHORIZED
        raise HTTPException(status_code=code, detail=message)
    return {"status": "active", "agent_id": agent_id, "message": message}


@router.get("/hardening-status", response_model=HardeningStatusResponse)
def get_hardening_status(
    service: EmergencyService = Depends(get_emergency_service),
) -> HardeningStatusResponse:
    """Inspect runtime isolation capabilities, seccomp presence, and audit integrity."""
    return service.get_hardening_status()
