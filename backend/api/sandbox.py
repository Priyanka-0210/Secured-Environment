"""FastAPI endpoints for policy-gated sandbox execution and workspace access."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from backend.services.sandbox_service import SandboxFileResult, SandboxService
from sandbox.isolation.models import (
    ExecutionResult,
    IsolationProfile,
    SandboxCommandRequest,
    SandboxFileReadRequest,
    SandboxFileWriteRequest,
)


router = APIRouter(prefix="/api/v1/sandbox", tags=["sandbox"])


def get_sandbox_service(request: Request) -> SandboxService:
    """Resolve the active SandboxService from FastAPI app state."""
    return request.app.state.sandbox_service


@router.get("/profile", response_model=IsolationProfile)
def get_isolation_profile(
    service: SandboxService = Depends(get_sandbox_service),
) -> IsolationProfile:
    """Inspect the active container isolation and resource-limit profile."""
    return service.isolation_profile


@router.post("/execute", response_model=ExecutionResult)
def execute_in_sandbox(
    payload: SandboxCommandRequest,
    service: SandboxService = Depends(get_sandbox_service),
) -> ExecutionResult:
    """Evaluate a command via PermissionEngine and run it inside an isolated container."""
    return service.execute_command(payload)


@router.post("/files/write", response_model=SandboxFileResult)
def write_sandbox_file(
    payload: SandboxFileWriteRequest,
    service: SandboxService = Depends(get_sandbox_service),
) -> SandboxFileResult:
    """Write a file into an agent's isolated workspace after policy validation."""
    return service.write_workspace_file(payload)


@router.post("/files/read", response_model=SandboxFileResult)
def read_sandbox_file(
    payload: SandboxFileReadRequest,
    service: SandboxService = Depends(get_sandbox_service),
) -> SandboxFileResult:
    """Read a file from an agent's isolated workspace after policy validation."""
    return service.read_workspace_file(payload)


@router.get("/files")
def list_sandbox_files(
    agent_id: Annotated[str, Query(min_length=1)] = "research-bot",
    service: SandboxService = Depends(get_sandbox_service),
) -> list[dict[str, object]]:
    """List real files currently present in an agent's isolated workspace."""
    return service.list_workspace_files(agent_id)
