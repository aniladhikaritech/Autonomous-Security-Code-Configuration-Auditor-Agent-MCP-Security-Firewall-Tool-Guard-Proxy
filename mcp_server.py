from __future__ import annotations

from pathlib import Path
from typing import Any
import ast
import json
import re
import uuid

import httpx

from firewall import EXCLUDED_DIRS, FirewallDenied, ToolGuard, sha256_text

RULES = {
    "SQLI": ("High", "SQL Injection", "Use parameterized database queries."),
    "WEAK_HASH": ("High", "Weak Password Hash", "Use PBKDF2 or a password-hashing library."),
    "SHELL": ("Critical", "Command Injection", "Avoid shell=True and pass a fixed argument list."),
    "DEBUG": ("Medium", "Debug Mode Enabled", "Disable debug mode in production."),
    "SECRET": ("Critical", "Hardcoded Secret", "Load credentials from environment variables."),
    "PICKLE": ("High", "Unsafe Deserialization", "Replace pickle.loads with JSON or a safe format."),
}

SECRET_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|API[_ -]?KEY|PASSWORD|PASSWD)[A-Z0-9_]*)\b\s*=\s*["']([^"']{6,})["']"""
)


def text_files(root: Path, guard: ToolGuard):
    result = []
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".txt", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini"}:
            continue
        try:
            guard.validate_file(path)
            result.append(path)
        except FirewallDenied:
            continue
    return result


def list_project_files(project_path: str, guard: ToolGuard) -> dict:
    root = guard.validate_directory(project_path)
    files = text_files(root, guard)
    return {
        "project": str(root),
        "count": len(files),
        "files": [path.relative_to(root).as_posix() for path in files],
    }


def scan_project(project_path: str, guard: ToolGuard) -> dict:
    root = guard.validate_directory(project_path)
    findings = []
    for path in text_files(root, guard):
        relative = path.relative_to(root).as_posix()
        source = path.read_text(encoding="utf-8", errors="ignore")
        lines = source.splitlines()

        for line_no, line in enumerate(lines, 1):
            match = SECRET_RE.search(line)
            if match:
                findings.append(make_finding("SECRET", relative, line_no, line, "Hardcoded credential; evidence redacted"))

        if path.suffix == ".py":
            try:
                tree = ast.parse(source)
            except SyntaxError:
                tree = None
            if tree:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        name = dotted_name(node.func)
                        if name in {"subprocess.run", "os.system", "os.popen"}:
                            shell_true = any(
                                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                                for kw in node.keywords
                            )
                            if name == "subprocess.run" and not shell_true:
                                continue
                            findings.append(make_finding("SHELL", relative, node.lineno, lines[node.lineno-1], "Unsafe shell execution"))
                        if name in {"pickle.loads", "pickle.load", "yaml.load"}:
                            findings.append(make_finding("PICKLE", relative, node.lineno, lines[node.lineno-1], "Unsafe deserialization"))
                        if name in {"md5", "hashlib.md5"}:
                            findings.append(make_finding("WEAK_HASH", relative, node.lineno, lines[node.lineno-1], "Weak password hash"))
                        if name in {"eval", "exec"}:
                            findings.append(make_finding("SHELL", relative, node.lineno, lines[node.lineno-1], "Dynamic code execution"))
                    if isinstance(node, ast.Assign):
                        target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                        if "DEBUG" in target_names and isinstance(node.value, ast.Constant) and node.value.value is True:
                            findings.append(make_finding("DEBUG", relative, node.lineno, lines[node.lineno-1], "Debug mode enabled"))
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            if isinstance(target, ast.Subscript):
                                container = dotted_name(target.value)
                                if container.endswith("config") and isinstance(target.slice, ast.Constant):
                                    if target.slice.value == "DEBUG" and isinstance(node.value, ast.Constant) and node.value.value is True:
                                        findings.append(make_finding("DEBUG", relative, node.lineno, lines[node.lineno-1], "Debug mode enabled"))

        for line_no, line in enumerate(lines, 1):
            if path.suffix == ".py" and ".execute(" in line:
                snippet = "\n".join(lines[max(0, line_no-8):min(len(lines), line_no+1)])
                if ('+"' in snippet or '"' in snippet and "+" in snippet or "f\"" in snippet or "f'" in snippet):
                    findings.append(make_finding("SQLI", relative, line_no, line, "Dynamic SQL query passed to execute"))

    unique = {}
    for finding in findings:
        key = (finding["rule"], finding["file"], finding["line"])
        unique[key] = finding
    ordered = list(unique.values())
    return {
        "project": str(root),
        "files_scanned": len(text_files(root, guard)),
        "findings": ordered,
    }


def dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def make_finding(rule: str, file: str, line: int, evidence: str, detail: str) -> dict:
    severity, title, remediation = RULES[rule]
    redacted_evidence = re.sub(r"""(["'])([^"']{6,})(["'])""", r"\1***REDACTED***\3", evidence)
    return {
        "id": f"{rule}-{file}-{line}",
        "rule": rule,
        "title": title,
        "severity": severity,
        "file": file,
        "line": line,
        "evidence": redacted_evidence.strip(),
        "description": detail,
        "remediation": remediation,
    }


def inspect_deps(manifest_path: str, guard: ToolGuard) -> dict:
    path = guard.validate_file(manifest_path)
    if path.name not in {"requirements.txt", "package.json", "package-lock.json"}:
        raise FirewallDenied("Only supported dependency manifests are allowed")

    packages = []
    if path.name == "requirements.txt":
        for raw in path.read_text(encoding="utf-8").splitlines():
            raw = raw.strip()
            match = re.match(r"^([A-Za-z0-9_.-]+(?:\[[^\]]+\])?)==([^\s;]+)", raw)
            if match:
                packages.append({"name": match.group(1), "version": match.group(2), "ecosystem": "PyPI"})
    elif path.name == "package.json":
        data = json.loads(path.read_text(encoding="utf-8"))
        for name, version in {**data.get("dependencies", {}), **data.get("devDependencies", {})}.items():
            clean = re.sub(r"^[~^<>=*v ]+", "", version)
            if clean:
                packages.append({"name": name, "version": clean, "ecosystem": "npm"})

    if not packages:
        return {"status": "completed", "message": "No pinned dependencies found.", "vulnerabilities": []}

    try:
        payload = {"queries": [
            {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]}
            for p in packages
        ]}
        response = httpx.post("https://api.osv.dev/v1/querybatch", json=payload, timeout=12)
        response.raise_for_status()
        results = response.json().get("results", [])
        vulnerabilities = []
        for package, result in zip(packages, results):
            for item in result.get("vulns", []):
                vulnerabilities.append({
                    "package": package["name"],
                    "installed_version": package["version"],
                    "vulnerability_id": item.get("id", "UNKNOWN"),
                    "summary": item.get("summary", "Vulnerability details unavailable"),
                })
        return {"status": "completed", "manifest": str(path), "packages": packages, "vulnerabilities": vulnerabilities}
    except Exception as exc:
        return {
            "status": "unavailable",
            "message": f"OSV dependency check unavailable: {exc}",
            "vulnerabilities": [],
        }
