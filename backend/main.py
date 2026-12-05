"""FastAPI entrypoint for the Secured_Environment security control plane."""

from pathlib import Path

from fastapi import Depends, FastAPI, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.api.approvals import router as approvals_router
from backend.api.audit import router as audit_router
from backend.api.emergency import router as emergency_router
from backend.api.monitoring import router as monitoring_router
from backend.api.permissions import router as permissions_router
from backend.api.sandbox import router as sandbox_router
from backend.config import Settings, get_settings
from backend.services.approval_service import ApprovalService
from backend.services.audit_service import AuditService
from backend.services.emergency_service import EmergencyService
from backend.services.monitoring_service import MonitoringService
from backend.services.permission_service import PermissionService
from backend.services.sandbox_service import SandboxService


class HealthResponse(BaseModel):
    """Health check payload reported by the control plane."""

    status: str
    service: str
    version: str
    environment: str
    fail_closed: bool


class ServiceInfoResponse(BaseModel):
    """Root metadata payload for the Secured_Environment API."""

    service: str
    version: str
    description: str
    health_endpoint: str
    docs_endpoint: str
    dashboard_endpoint: str = "/dashboard"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the Secured_Environment FastAPI application."""
    resolved_settings = settings or get_settings()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.version,
        description="Security control plane for isolated autonomous AI agents.",
    )
    permission_service = PermissionService(settings=resolved_settings)
    audit_service = AuditService(db_path=resolved_settings.audit_db_path)
    monitoring_service = MonitoringService(permission_engine=permission_service.engine)
    monitoring_service.engine.attach_event_sink(audit_service.record_runtime_event)
    permission_service.attach_monitoring(monitoring_service)
    approval_service = ApprovalService(
        permission_engine=permission_service.engine,
        audit_service=audit_service,
        settings=resolved_settings,
    )

    sandbox_service = SandboxService(
        permission_service=permission_service,
        settings=resolved_settings,
        monitoring_service=monitoring_service,
        approval_service=approval_service,
    )
    emergency_service = EmergencyService(
        permission_service=permission_service,
        approval_service=approval_service,
        audit_service=audit_service,
        sandbox_service=sandbox_service,
        monitoring_healthy_fn=lambda: monitoring_service.healthy,
    )

    app.state.permission_service = permission_service
    app.state.audit_service = audit_service
    app.state.monitoring_service = monitoring_service
    app.state.approval_service = approval_service
    app.state.sandbox_service = sandbox_service
    app.state.emergency_service = emergency_service
    app.include_router(permissions_router)
    app.include_router(sandbox_router)
    app.include_router(monitoring_router)
    app.include_router(audit_router)
    app.include_router(approvals_router)
    app.include_router(emergency_router)

    dashboard_dir = Path(__file__).resolve().parent.parent / "dashboard"
    if dashboard_dir.is_dir():
        app.mount(
            "/dashboard/static",
            StaticFiles(directory=str(dashboard_dir)),
            name="dashboard-static",
        )

        @app.get("/dashboard", include_in_schema=False)
        def dashboard_home() -> FileResponse:
            """Serve the Secured_Environment Security Control Room UI."""
            return FileResponse(str(dashboard_dir / "index.html"))

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        """Return empty 204 response so browser favicon requests do not 404."""
        return Response(status_code=204)

    def _active_settings() -> Settings:
        return resolved_settings

    @app.get("/", response_model=ServiceInfoResponse, tags=["system"])
    def root(cfg: Settings = Depends(_active_settings)) -> ServiceInfoResponse:
        """Return basic control-plane metadata and discovery links."""
        return ServiceInfoResponse(
            service=cfg.app_name,
            version=cfg.version,
            description="Security control plane for autonomous AI agents.",
            health_endpoint="/health",
            docs_endpoint="/docs",
            dashboard_endpoint="/dashboard",
        )

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health(cfg: Settings = Depends(_active_settings)) -> HealthResponse:
        """Report control-plane readiness and active security posture."""
        return HealthResponse(
            status="ok",
            service=cfg.app_name,
            version=cfg.version,
            environment=cfg.environment,
            fail_closed=cfg.fail_closed,
        )

    return app


app = create_app()
