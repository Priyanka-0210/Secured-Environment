"""Service and FastAPI handler tests for the Permission Engine API."""

from fastapi import HTTPException

from backend.api.permissions import (
    evaluate_permission,
    get_agent,
    list_agents,
    list_policy_rules,
    register_agent,
)
from backend.config import Settings
from backend.main import create_app
from backend.services.permission_service import PermissionService
from security.permission_engine.models import ActionRequest, ActionType, AgentProfile, Decision


def test_permission_service_registers_and_evaluates() -> None:
    service = PermissionService(settings=Settings())

    agents = service.list_agents()
    assert any(agent.agent_id == "research-bot" for agent in agents)

    custom_bot = AgentProfile(
        agent_id="audit-reader",
        name="AuditReader",
        allowed_actions=[ActionType.FILE_READ],
        workspace_root="/workspace/reports",
    )
    service.register_agent(custom_bot)

    allowed = service.evaluate_action(
        ActionRequest(
            agent_id="audit-reader",
            action=ActionType.FILE_READ,
            target="/workspace/reports/summary.csv",
        )
    )
    denied = service.evaluate_action(
        ActionRequest(
            agent_id="audit-reader",
            action=ActionType.FILE_WRITE,
            target="/workspace/reports/summary.py",
        )
    )

    assert allowed.decision == Decision.ALLOW
    assert denied.decision == Decision.DENY


def test_fastapi_app_wires_permission_routes_and_handlers() -> None:
    app = create_app(Settings(environment="testing"))
    route_paths = set(app.openapi()["paths"].keys())
    assert "/api/v1/permissions/evaluate" in route_paths
    assert "/api/v1/permissions/agents" in route_paths
    assert "/api/v1/permissions/agents/{agent_id}" in route_paths
    assert "/api/v1/permissions/policy" in route_paths

    service: PermissionService = app.state.permission_service

    decision = evaluate_permission(
        ActionRequest(
            agent_id="research-bot",
            action=ActionType.FILE_READ,
            target="/workspace/data.csv",
        ),
        service=service,
    )
    assert decision.decision == Decision.ALLOW

    assert len(list_agents(service=service)) >= 1
    assert len(list_policy_rules(service=service)) >= 1

    new_agent = AgentProfile(
        agent_id="helper-bot",
        name="HelperBot",
        allowed_actions=[ActionType.FILE_READ],
    )
    created = register_agent(new_agent, service=service)
    assert created.agent_id == "helper-bot"
    assert get_agent("helper-bot", service=service).name == "HelperBot"

    try:
        get_agent("missing-bot", service=service)
        raise AssertionError("Expected HTTPException 404")
    except HTTPException as exc:
        assert exc.status_code == 404
