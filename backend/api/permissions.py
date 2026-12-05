"""Permission evaluation and policy inspection endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.services.permission_service import PermissionService
from security.permission_engine.models import (
    ActionRequest,
    ActionType,
    AgentProfile,
    PolicyDecision,
    PolicyRule,
)


router = APIRouter(prefix="/api/v1/permissions", tags=["permissions"])


def get_permission_service(request: Request) -> PermissionService:
    """Resolve the active PermissionService from FastAPI app state."""
    return request.app.state.permission_service


@router.post("/evaluate", response_model=PolicyDecision)
def evaluate_permission(
    payload: ActionRequest,
    service: PermissionService = Depends(get_permission_service),
) -> PolicyDecision:
    """Evaluate an agent action request and return ALLOW, DENY, or REQUIRE_APPROVAL."""
    return service.evaluate_action(payload)


@router.get("/agents", response_model=list[AgentProfile])
def list_agents(
    service: PermissionService = Depends(get_permission_service),
) -> list[AgentProfile]:
    """List registered autonomous agent profiles."""
    return service.list_agents()


@router.get("/agents/{agent_id}", response_model=AgentProfile)
def get_agent(
    agent_id: str,
    service: PermissionService = Depends(get_permission_service),
) -> AgentProfile:
    """Fetch a registered agent profile by ID."""
    agent = service.get_agent(agent_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Agent '{agent_id}' not found.",
        )
    return agent


@router.post("/agents", response_model=AgentProfile, status_code=status.HTTP_201_CREATED)
def register_agent(
    profile: AgentProfile,
    service: PermissionService = Depends(get_permission_service),
) -> AgentProfile:
    """Register or update an agent profile on the control plane."""
    return service.register_agent(profile)


@router.get("/policy", response_model=list[PolicyRule])
def list_policy_rules(
    service: PermissionService = Depends(get_permission_service),
) -> list[PolicyRule]:
    """Inspect active permission rules ordered by evaluation priority."""
    return service.list_rules()


@router.get("/actions", response_model=list[str])
def list_action_types() -> list[str]:
    """Return all supported ActionType values from the Permission Engine."""
    return [action.value for action in ActionType]
