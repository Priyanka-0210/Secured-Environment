"""Resource limit configuration for isolated agent containers."""

from pydantic import BaseModel, Field


class ResourceLimits(BaseModel):
    """Cgroup and execution-time constraints enforced on every agent container."""

    memory_mb: int = Field(default=256, ge=64, le=4096)
    cpus: float = Field(default=1.0, gt=0.0, le=8.0)
    pids_limit: int = Field(default=64, ge=8, le=512)
    timeout_seconds: int = Field(default=30, ge=1, le=300)
    tmpfs_size_mb: int = Field(default=64, ge=8, le=512)

    @property
    def memory_flag(self) -> str:
        """Return Docker --memory flag value."""
        return f"{self.memory_mb}m"

    @property
    def cpus_flag(self) -> str:
        """Return Docker --cpus flag value."""
        return f"{self.cpus:.2f}"
