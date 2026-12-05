"""Tests for Phase 7 security hardening: seccomp, secret scrubbing, runtime probes, and emergency kill."""

import json
from pathlib import Path
import subprocess

from fastapi import HTTPException

from backend.api.emergency import get_hardening_status, reactivate_agent, terminate_agent
from backend.config import Settings
from backend.main import create_app
from backend.services.emergency_service import (
    EmergencyReactivateRequest,
    EmergencyService,
    EmergencyTerminateRequest,
)
from sandbox.container_manager.docker_runner import ContainerRunOutcome, DockerRunner
from sandbox.isolation.hardening import SecretScrubber, probe_runtime_capabilities
from sandbox.isolation.models import ExecutionStatus, IsolationProfile, SandboxCommandRequest
from security.approval_gateway.models import ApprovalDecisionInput, ApprovalStatus
from security.permission_engine.models import ActionRequest, ActionType, Decision

def test_seccomp_profile_is_valid_json_and_blocks_dangerous_syscalls() -> None:
    seccomp_path = Path("security/policies/seccomp_agent.json")
    assert seccomp_path.is_file()
    profile = json.loads(seccomp_path.read_text(encoding="utf-8"))
    blocked_names = set(profile["syscalls"][0]["names"])
    for syscall in ("ptrace", "mount", "setns", "unshare", "kexec_load", "bpf"):
        assert syscall in blocked_names

def test_docker_runner_includes_seccomp_and_scrubbed_env(tmp_path: Path) -> None:
    runner = DockerRunner()
    cmd = runner.build_run_command(
        workspace_host_path=tmp_path,
        command_args=["python3", "/workspace/app.py"],
        container_name="secenv-test-seccomp",
        profile=IsolationProfile(runtime="runsc"),
    )
    assert "--runtime" in cmd and "runsc" in cmd
    assert any(arg.startswith("--security-opt=seccomp=") for arg in cmd)
    assert "HOME=/tmp" in cmd

def test_secret_scrubber_redacts_host_password_and_api_tokens(tmp_path: Path) -> None:
    scrubber = SecretScrubber(exact_secrets=["super-secret-host-pass"])
    raw = "Error: password=abc123 TOKEN=xyz sk-abcdefghijklmnop Bearer tok_1234567890 super-secret-host-pass"
    scrubbed = scrubber.scrub(raw)
    assert "super-secret-host-pass" not in scrubbed
    assert "sk-abcdefghijklmnop" not in scrubbed
    assert "tok_1234567890" not in scrubbed
    assert "[REDACTED]" in scrubbed

def test_runtime_capability_probe_reports_seccomp() -> None:
    caps = probe_runtime_capabilities()
    assert caps.seccomp_profile_present is True
    assert caps.recommended_runtime in {"runsc", "runc-hardened"}

def test_emergency_terminate_suspends_agent_revokes_tokens_and_requires_password_to_resume(
    tmp_path: Path, monkeypatch
) -> None:
    app = create_app(
        Settings(
            environment="testing",
            audit_db_path=str(tmp_path / "audit.db"),
            sandbox_workspaces_dir=str(tmp_path / "workspaces"),
            approval_password="owner-master-password",
        )
    )
    paths = set(app.openapi()["paths"].keys())
    assert "/api/v1/emergency/agents/{agent_id}/terminate" in paths
    assert "/api/v1/emergency/agents/{agent_id}/reactivate" in paths
    assert "/api/v1/emergency/hardening-status" in paths

    apr_svc = app.state.approval_service
    pending = apr_svc.request_approval(
        ActionRequest(agent_id="research-bot", action=ActionType.PACKAGE_INSTALL, target="pandas")
    )
    approved_req = apr_svc.request_approval(
        ActionRequest(agent_id="research-bot", action=ActionType.PACKAGE_INSTALL, target="numpy")
    )
    apr_svc.decide(
        approved_req.approval_id,
        ApprovalDecisionInput(approve=True, password="owner-master-password"),
    )

    killed_calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        if "ps" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "abc123def456\n", "")
        killed_calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    em_svc: EmergencyService = app.state.emergency_service
    term = terminate_agent(
        "research-bot",
        EmergencyTerminateRequest(reason="Suspected exfiltration attempt"),
        service=em_svc,
    )
    assert term.agent_suspended is True
    assert term.revoked_approvals == 2
    assert term.killed_containers == ["abc123def456"]
    assert killed_calls[0][:3] == ["docker", "rm", "-f"]

    assert apr_svc.get_request(pending.approval_id).status == ApprovalStatus.REVOKED
    assert apr_svc.get_request(approved_req.approval_id).status == ApprovalStatus.REVOKED

    blocked = app.state.permission_service.evaluate_action(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/workspace/data.csv")
    )
    assert blocked.decision == Decision.DENY
    assert blocked.matched_rule_id == "DENY_INACTIVE_AGENT"

    try:
        reactivate_agent(
            "research-bot",
            EmergencyReactivateRequest(password="wrong-pass"),
            service=em_svc,
        )
        raise AssertionError("Expected 401 on wrong password")
    except HTTPException as exc:
        assert exc.status_code == 401

    resumed = reactivate_agent(
        "research-bot",
        EmergencyReactivateRequest(password="owner-master-password", reason="Cleared"),
        service=em_svc,
    )
    assert resumed["status"] == "active"

    allowed_again = app.state.permission_service.evaluate_action(
        ActionRequest(agent_id="research-bot", action=ActionType.FILE_READ, target="/workspace/data.csv")
    )
    assert allowed_again.decision == Decision.ALLOW

    status_resp = get_hardening_status(service=em_svc)
    assert status_resp.fail_closed is True
    assert status_resp.audit_integrity.valid is True
    assert status_resp.runtime_capabilities.seccomp_profile_present is True

    app.state.audit_service.close()
