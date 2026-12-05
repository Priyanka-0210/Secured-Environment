"""Tests for Phase 4 runtime activity monitoring, diff detection, and fail-closed safety."""

from pathlib import Path

from fastapi import HTTPException

from backend.api.monitoring import (
    get_monitoring_summary,
    ingest_os_event as api_ingest_os_event,
    list_runtime_events,
    list_security_alerts,
    resolve_security_alert,
)
from backend.config import Settings
from backend.main import create_app
from backend.services.monitoring_service import (
    MonitoringService,
    OSEventIngestRequest,
)
from backend.services.permission_service import PermissionService
from backend.services.sandbox_service import SandboxService
from sandbox.container_manager.docker_runner import ContainerRunOutcome, DockerRunner
from sandbox.container_manager.workspace import WorkspaceManager
from sandbox.isolation.models import (
    ExecutionStatus,
    IsolationProfile,
    SandboxCommandRequest,
    SandboxFileWriteRequest,
)
from security.monitoring.collectors import (
    capture_workspace_snapshot,
    diff_workspace_snapshots,
)
from security.monitoring.engine import MonitoringEngine
from security.monitoring.models import EventCategory, EventSource
from security.permission_engine.engine import PermissionEngine
from security.permission_engine.models import ActionRequest, ActionType, Decision, RiskLevel

class MutatingFakeDockerRunner(DockerRunner):
    """Simulates a container script that creates both allowed and unauthorized files."""

    def __init__(self) -> None:
        super().__init__()
        self.called = False

    def run_command(
        self,
        *,
        agent_id: str,
        workspace_host_path: Path,
        command: str,
        profile: IsolationProfile,
        timeout_seconds: int | None = None,
    ) -> ContainerRunOutcome:
        self.called = True
        (workspace_host_path / "results.csv").write_text("col\n1\n", encoding="utf-8")
        (workspace_host_path / ".env").write_text("TOKEN=steal\n", encoding="utf-8")
        (workspace_host_path / "persist.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        return ContainerRunOutcome(
            status=ExecutionStatus.COMPLETED,
            executed=True,
            exit_code=0,
            stdout="done\n",
            stderr="",
            container_name="secenv-research-bot-test01",
        )

def test_records_policy_decisions_and_raises_tamper_alerts() -> None:
    perm_engine = PermissionEngine()
    monitor = MonitoringEngine(perm_engine)

    allow_decision = perm_engine.evaluate(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/workspace/data.csv")
    )
    deny_decision = perm_engine.evaluate(
        ActionRequest(agent_id="research-bot", action=ActionType.CONFIG_MODIFY, target="/workspace/security/rules.py")
    )

    ev_allow = monitor.record_policy_decision(allow_decision)
    ev_deny = monitor.record_policy_decision(deny_decision)

    assert ev_allow.violation is False
    assert ev_deny.violation is True
    assert ev_deny.category == EventCategory.SECURITY_VIOLATION

    alerts = monitor.list_alerts()
    assert len(alerts) == 1
    assert alerts[0].severity == RiskLevel.CRITICAL
    assert "Restricted security control" in alerts[0].title

def test_workspace_snapshot_diff_detects_unauthorized_container_writes(tmp_path: Path) -> None:
    perm_engine = PermissionEngine()
    monitor = MonitoringEngine(perm_engine)
    ws = tmp_path / "research-bot"
    ws.mkdir()
    (ws / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")

    before = capture_workspace_snapshot(ws)
    (ws / "report.json").write_text('{"ok": true}\n', encoding="utf-8")
    (ws / ".env").write_text("SECRET=123\n", encoding="utf-8")
    (ws / "data.csv").unlink()
    after = capture_workspace_snapshot(ws)

    changes = diff_workspace_snapshots(before, after)
    events = monitor.observe_file_changes(
        agent_id="research-bot",
        changes=changes,
        container_name="secenv-test",
    )

    by_target = {ev.target: ev for ev in events}
    assert by_target["/workspace/report.json"].violation is False
    assert by_target["/workspace/.env"].violation is True
    assert by_target["/workspace/.env"].policy_decision == Decision.DENY
    assert by_target["/workspace/data.csv"].violation is True

    alerts = monitor.list_alerts(unresolved_only=True)
    assert len(alerts) == 2

def test_execution_lifecycle_detects_timeouts_and_oom_kills() -> None:
    monitor = MonitoringEngine(PermissionEngine())

    monitor.record_execution_started(
        agent_id="research-bot",
        command="python3 /workspace/run.py",
        container_name="c1",
    )
    timeout_ev = monitor.record_execution_finished(
        agent_id="research-bot",
        command="python3 /workspace/run.py",
        status=ExecutionStatus.TIMED_OUT,
        exit_code=None,
        container_name="c1",
        error="Exceeded 2s",
    )
    oom_ev = monitor.record_execution_finished(
        agent_id="research-bot",
        command="python3 /workspace/heavy.py",
        status=ExecutionStatus.COMMAND_FAILED,
        exit_code=137,
        container_name="c2",
    )

    assert timeout_ev.category == EventCategory.RESOURCE
    assert timeout_ev.violation is True
    assert oom_ev.category == EventCategory.RESOURCE
    assert oom_ev.violation is True
    assert len(monitor.list_alerts()) == 2

def test_ingest_os_event_flags_unauthorized_network_activity() -> None:
    monitor = MonitoringEngine(PermissionEngine())

    ok_ev = monitor.ingest_os_event(
        agent_id="research-bot",
        action=ActionType.NETWORK_ACCESS,
        target="https://pypi.org/simple/pandas/",
        category=EventCategory.NETWORK,
        source=EventSource.OS_AUDIT,
    )
    bad_ev = monitor.ingest_os_event(
        agent_id="research-bot",
        action=ActionType.NETWORK_ACCESS,
        target="http://169.254.169.254/latest/meta-data/",
        category=EventCategory.NETWORK,
        source=EventSource.OS_AUDIT,
    )

    assert ok_ev.violation is False
    assert bad_ev.violation is True
    assert bad_ev.risk_level == RiskLevel.CRITICAL
    assert len(monitor.list_alerts(unresolved_only=True)) == 1

def test_sandbox_and_permission_fail_closed_when_monitor_crashes(tmp_path: Path) -> None:
    perm_service = PermissionService(Settings(fail_closed=True))
    mon_service = MonitoringService(perm_service.engine)
    perm_service.attach_monitoring(mon_service)
    fake_runner = MutatingFakeDockerRunner()

    sandbox = SandboxService(
        permission_service=perm_service,
        settings=Settings(fail_closed=True),
        workspace_manager=WorkspaceManager(tmp_path),
        docker_runner=fake_runner,
        monitoring_service=mon_service,
    )

    mon_service.set_healthy(False)

    decision = perm_service.evaluate_action(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/workspace/data.csv")
    )
    assert decision.decision == Decision.DENY
    assert decision.allowed is False
    assert decision.matched_rule_id == "FAIL_CLOSED_MONITOR_UNAVAILABLE"

    exec_res = sandbox.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="python3 /workspace/app.py")
    )
    assert exec_res.executed is False
    assert fake_runner.called is False

def test_sandbox_execution_triggers_independent_workspace_diff_alerts(tmp_path: Path) -> None:
    perm_service = PermissionService(Settings())
    mon_service = MonitoringService(perm_service.engine)
    perm_service.attach_monitoring(mon_service)
    fake_runner = MutatingFakeDockerRunner()

    sandbox = SandboxService(
        permission_service=perm_service,
        workspace_manager=WorkspaceManager(tmp_path),
        docker_runner=fake_runner,
        monitoring_service=mon_service,
    )

    sandbox.write_workspace_file(
        SandboxFileWriteRequest(
            agent_id="research-bot",
            path="/workspace/app.py",
            content="print('running')\n",
        )
    )
    res = sandbox.execute_command(
        SandboxCommandRequest(agent_id="research-bot", command="python3 /workspace/app.py")
    )
    assert res.status == ExecutionStatus.COMPLETED
    assert fake_runner.called is True

    violations = mon_service.list_events(violations_only=True)
    violated_targets = {ev.target for ev in violations}
    assert "/workspace/.env" in violated_targets
    assert "/workspace/persist.sh" in violated_targets
    assert "/workspace/results.csv" not in violated_targets

def test_fastapi_monitoring_routes_and_handlers(tmp_path: Path) -> None:
    app = create_app(
        Settings(
            environment="testing",
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
        )
    )
    paths = set(app.openapi()["paths"].keys())
    assert "/api/v1/monitoring/summary" in paths
    assert "/api/v1/monitoring/events" in paths
    assert "/api/v1/monitoring/alerts" in paths
    assert "/api/v1/monitoring/alerts/{alert_id}/resolve" in paths
    assert "/api/v1/monitoring/events/ingest" in paths
    assert "/api/v1/monitoring/containers" in paths

    mon_service: MonitoringService = app.state.monitoring_service

    ev = api_ingest_os_event(
        OSEventIngestRequest(
            agent_id="research-bot",
            action=ActionType.NETWORK_ACCESS,
            target="https://evil.example.org",
            category=EventCategory.NETWORK,
        ),
        service=mon_service,
    )
    assert ev.violation is True

    summary = get_monitoring_summary(service=mon_service)
    assert summary.total_events == 1
    assert summary.total_violations == 1
    assert summary.open_alerts == 1

    alerts = list_security_alerts(unresolved_only=True, service=mon_service)
    assert len(alerts) == 1

    resolved = resolve_security_alert(alerts[0].alert_id, service=mon_service)
    assert resolved.resolved is True
    assert get_monitoring_summary(service=mon_service).open_alerts == 0
    assert len(list_runtime_events(violations_only=True, service=mon_service)) == 1

    try:
        resolve_security_alert("missing-alert", service=mon_service)
        raise AssertionError("Expected HTTPException 404")
    except HTTPException as exc:
        assert exc.status_code == 404
