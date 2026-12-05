"""Application configuration for Secured_Environment."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the Secured_Environment control plane."""

    app_name: str = "Secured_Environment"
    version: str = "0.1.0"
    environment: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    fail_closed: bool = True
    workspace_root: str = "/workspace"
    sandbox_workspaces_dir: str = ".sandbox_workspaces"
    sandbox_image: str = "secured-env-agent:latest"
    sandbox_timeout_seconds: int = 30
    audit_db_path: str = ".audit_data/audit.db"
    approval_password: str = ""
    approval_ttl_seconds: int = 300
    approval_max_attempts: int = 3

    model_config = SettingsConfigDict(
        env_prefix="SECURED_ENV_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
