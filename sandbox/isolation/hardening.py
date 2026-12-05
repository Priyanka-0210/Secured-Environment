"""Security hardening utilities: runtime capability probing and secret scrubbing."""

from pathlib import Path
import re
import shutil
import subprocess

from pydantic import BaseModel


_SECRET_PATTERNS = (
    re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[^\s'\";]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{16,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{10,}"),
)


class RuntimeCapabilities(BaseModel):
    """Observed isolation capabilities of the current host environment."""

    docker_available: bool
    docker_daemon_reachable: bool
    agent_image_ready: bool
    gvisor_runsc_available: bool
    kvm_available: bool
    seccomp_profile_present: bool
    recommended_runtime: str
    notes: list[str]


def probe_runtime_capabilities(
    seccomp_profile_path: str | Path = "security/policies/seccomp_agent.json",
    docker_binary: str = "docker",
    agent_image: str = "secured-env-agent:latest",
) -> RuntimeCapabilities:
    """Inspect host runtime support for Docker, gVisor (runsc), KVM/Firecracker, and seccomp."""
    docker_available = shutil.which(docker_binary) is not None
    docker_daemon_reachable = False
    agent_image_ready = False
    gvisor_available = shutil.which("runsc") is not None
    kvm_available = Path("/dev/kvm").exists()
    seccomp_present = Path(seccomp_profile_path).is_file()
    notes: list[str] = []

    if docker_available:
        try:
            info = subprocess.run(
                [docker_binary, "info", "--format", "{{json .Runtimes}}"],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            if info.returncode == 0:
                docker_daemon_reachable = True
                if "runsc" in info.stdout:
                    gvisor_available = True
        except Exception:
            pass

        if docker_daemon_reachable:
            try:
                img = subprocess.run(
                    [docker_binary, "image", "inspect", agent_image],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    shell=False,
                )
                agent_image_ready = img.returncode == 0
            except Exception:
                pass

    if not docker_daemon_reachable:
        notes.append("Docker daemon unreachable from current process.")
    elif not agent_image_ready:
        notes.append(f"Agent image '{agent_image}' is not built yet.")
    if not gvisor_available:
        notes.append("gVisor (runsc) not detected; using hardened Docker runtime with seccomp/cap-drop.")
    if not kvm_available:
        notes.append("/dev/kvm not available; Firecracker microVMs require a KVM-enabled Linux host.")

    recommended = "runsc" if gvisor_available else "runc-hardened"
    return RuntimeCapabilities(
        docker_available=docker_available,
        docker_daemon_reachable=docker_daemon_reachable,
        agent_image_ready=agent_image_ready,
        gvisor_runsc_available=gvisor_available,
        kvm_available=kvm_available,
        seccomp_profile_present=seccomp_present,
        recommended_runtime=recommended,
        notes=notes,
    )


class SecretScrubber:
    """Redacts sensitive host credentials or secret patterns from output and logs."""

    def __init__(self, exact_secrets: list[str] | None = None) -> None:
        self._exact_secrets = [s for s in (exact_secrets or []) if s]

    def scrub(self, text: str) -> str:
        """Replace secret tokens or key/value credentials with [REDACTED]."""
        if not text:
            return text
        cleaned = text
        for secret in self._exact_secrets:
            if secret in cleaned:
                cleaned = cleaned.replace(secret, "[REDACTED]")
        for pattern in _SECRET_PATTERNS:
            cleaned = pattern.sub("[REDACTED]", cleaned)
        return cleaned
