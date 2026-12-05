from __future__ import annotations

from pathlib import Path
from typing import Iterable
import hashlib
import json
import re

MAX_FILE_SIZE = 1024 * 1024
EXCLUDED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules"}


class FirewallDenied(PermissionError):
    pass


class ToolGuard:
    ALLOW_READ = {"scan", "inspect_deps", "list_files"}
    ALLOW_PROPOSE = {"propose_patch"}
    ALLOW_APPLY = {"apply_patch"}

    def __init__(self, approved_root: str | Path):
        self.approved_root = Path(approved_root).resolve()
        self.audit: list[dict] = []

    def validate_file(self, raw_path: str | Path) -> Path:
        if not isinstance(raw_path, (str, Path)):
            raise FirewallDenied("Invalid path")
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            workspace_candidate = (Path.cwd() / candidate).resolve()
            candidate = (
                workspace_candidate
                if workspace_candidate.is_relative_to(self.approved_root)
                else self.approved_root / candidate
            )
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self.approved_root):
            raise FirewallDenied("Access denied: path escapes approved workspace")
        if resolved.is_symlink():
            raise FirewallDenied("Access denied: symbolic links are not allowed")
        if not resolved.is_file():
            raise FirewallDenied("Target is not a regular file")
        if resolved.stat().st_size > MAX_FILE_SIZE:
            raise FirewallDenied("Target exceeds file size limit")
        return resolved

    def validate_directory(self, raw_path: str | Path) -> Path:
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            workspace_candidate = (Path.cwd() / candidate).resolve()
            candidate = (
                workspace_candidate
                if workspace_candidate.is_relative_to(self.approved_root)
                else self.approved_root / candidate
            )
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self.approved_root):
            raise FirewallDenied("Access denied: path escapes approved workspace")
        if resolved.is_symlink():
            raise FirewallDenied("Symbolic link directories are not allowed")
        if not resolved.is_dir():
            raise FirewallDenied("Target is not a directory")
        return resolved

    def execute(self, tool_name: str, operation: str, arguments: dict, handler):
        allowed = (
            (operation == "READ" and tool_name in self.ALLOW_READ)
            or (operation == "PROPOSE" and tool_name in self.ALLOW_PROPOSE)
            or (operation == "APPLY" and tool_name in self.ALLOW_APPLY)
        )
        status = "ALLOWED" if allowed else "DENIED"
        if not allowed:
            self._log(tool_name, operation, status, "Tool is not authorized")
            raise FirewallDenied(f"{tool_name} is denied by Tool-Guard policy")
        try:
            result = handler(arguments)
            self._log(tool_name, operation, status, "Execution completed")
            return result
        except Exception as exc:
            self._log(tool_name, operation, "DENIED", str(exc))
            raise

    def _log(self, tool_name: str, operation: str, status: str, detail: str):
        self.audit.append({
            "tool": tool_name,
            "operation": operation,
            "status": status,
            "detail": detail,
        })


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
