"""Pytest configuration isolating runtime audit DB and sandbox workspaces from repo state."""

import os
from pathlib import Path
import shutil
import tempfile


_TEST_TMP_DIR: Path | None = None


def pytest_configure() -> None:
    """Redirect default audit DB and sandbox workspace paths into a temp dir for all tests."""
    global _TEST_TMP_DIR
    _TEST_TMP_DIR = Path(tempfile.mkdtemp(prefix="secenv_pytest_"))
    os.environ["SECURED_ENV_AUDIT_DB_PATH"] = str(_TEST_TMP_DIR / "audit.db")
    os.environ["SECURED_ENV_SANDBOX_WORKSPACES_DIR"] = str(_TEST_TMP_DIR / "workspaces")

    from backend.config import get_settings

    get_settings.cache_clear()


def pytest_unconfigure() -> None:
    """Clean up temporary pytest audit/workspace directories."""
    if _TEST_TMP_DIR is not None and _TEST_TMP_DIR.exists():
        shutil.rmtree(_TEST_TMP_DIR, ignore_errors=True)
