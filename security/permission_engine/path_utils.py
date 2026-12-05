"""Target normalization and pattern matching utilities for Permission Engine."""

from functools import lru_cache
import posixpath
import re
from urllib.parse import urlparse

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:(?:/|$)")
_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*")

class UnsafeTargetError(ValueError):
    """Raised when a target string contains malformed or hostile syntax."""

def _validate_raw_target(raw_target: str) -> str:
    """Reject empty strings, null bytes, and control characters."""
    if not isinstance(raw_target, str):
        raise UnsafeTargetError("Target must be a string.")
    if "\x00" in raw_target:
        raise UnsafeTargetError("Null byte detected in target.")
    if any(ord(ch) < 32 for ch in raw_target):
        raise UnsafeTargetError("Control character detected in target.")
    cleaned = raw_target.strip()
    if not cleaned:
        raise UnsafeTargetError("Target must not be empty.")
    return cleaned

def normalize_workspace_root(workspace_root: str) -> str:
    """Return a canonical POSIX workspace root path."""
    cleaned = _validate_raw_target(workspace_root).replace("\\", "/")
    if not cleaned.startswith("/"):
        raise UnsafeTargetError("Workspace root must be an absolute POSIX path.")
    normalized = posixpath.normpath(cleaned)
    if normalized == "/":
        raise UnsafeTargetError("Workspace root cannot be filesystem root '/'.")
    return normalized

def normalize_path_target(raw_target: str, workspace_root: str = "/workspace") -> str:
    """Canonicalize a filesystem path without allowing traversal escapes.

    Windows drive paths (e.g. ``C:/Users/...``), UNC paths (``//host/share``),
    and home-relative paths (``~/...``) are preserved in normalized form so
    outside-workspace rules explicitly catch and deny them.
    """
    cleaned = _validate_raw_target(raw_target).replace("\\", "/")
    ws_root = normalize_workspace_root(workspace_root)

    if cleaned.startswith("//"):
        rest = posixpath.normpath(cleaned.lstrip("/"))
        return f"//{rest}"

    if _WINDOWS_DRIVE_RE.match(cleaned):
        drive = cleaned[:2].upper()
        tail = cleaned[2:] or "/"
        if not tail.startswith("/"):
            tail = "/" + tail
        normalized_tail = posixpath.normpath(tail)
        return f"{drive}{normalized_tail}"

    if cleaned == "~" or cleaned.startswith("~/"):
        return "~" if cleaned == "~" else "~/" + posixpath.normpath(cleaned[2:]).lstrip("/")

    if cleaned.startswith("/"):
        return posixpath.normpath(cleaned)

    return posixpath.normpath(posixpath.join(ws_root, cleaned))

def is_within_workspace(normalized_path: str, workspace_root: str = "/workspace") -> bool:
    """Return True only if normalized_path is inside workspace_root."""
    ws_root = normalize_workspace_root(workspace_root)
    if not normalized_path.startswith("/") or normalized_path.startswith("//"):
        return False
    return normalized_path == ws_root or normalized_path.startswith(ws_root + "/")

def normalize_package_target(raw_target: str) -> str:
    """Extract canonical lowercase Python/OS package name from a requirement spec."""
    cleaned = _validate_raw_target(raw_target)
    match = _PACKAGE_NAME_RE.match(cleaned)
    if not match:
        raise UnsafeTargetError(f"Invalid package identifier: {cleaned!r}")
    return match.group(0).lower().replace("_", "-")

def normalize_network_target(raw_target: str) -> str:
    """Extract lowercase hostname/IP from a URL or host[:port] target."""
    cleaned = _validate_raw_target(raw_target)
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname
    else:
        parsed = urlparse(f"https://{cleaned}")
        host = parsed.hostname

    if not host:
        raise UnsafeTargetError(f"Invalid network target: {cleaned!r}")
    return host.lower().rstrip(".")

def normalize_command_target(raw_target: str) -> str:
    """Collapse repeated whitespace in a command string for deterministic matching."""
    cleaned = _validate_raw_target(raw_target)
    return " ".join(cleaned.split())

@lru_cache(maxsize=512)
def _compile_glob_regex(pattern: str) -> re.Pattern[str]:
    """Compile a path/string glob pattern supporting '*' and '**' into regex."""
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 2] == "**":
            if i + 2 < n and pattern[i + 2] == "/":
                parts.append("(?:.*/)?")
                i += 3
            else:
                parts.append(".*")
                i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))

def matches_target_pattern(
    normalized_target: str,
    pattern: str,
    workspace_root: str = "/workspace",
    *,
    case_insensitive: bool = False,
) -> bool:
    """Match a normalized target against a policy pattern.

    Supports ``{workspace}`` placeholder expansion, ``**`` recursive globs,
    and ``*`` single-segment globs.
    """
    ws_root = normalize_workspace_root(workspace_root)
    expanded = pattern.replace("{workspace}", ws_root).replace("\\", "/")
    candidate = normalized_target
    if case_insensitive:
        expanded = expanded.lower()
        candidate = candidate.lower()
    return bool(_compile_glob_regex(expanded).match(candidate))
