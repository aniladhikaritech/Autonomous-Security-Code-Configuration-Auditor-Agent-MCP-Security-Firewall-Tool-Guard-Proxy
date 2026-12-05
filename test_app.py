from pathlib import Path
from tempfile import TemporaryDirectory

from firewall import FirewallDenied, ToolGuard
from mcp_server import scan_project
from reset_demo import reset_demo_repository


def test_scan_detects_demo_vulnerabilities():
    base = Path(__file__).resolve().parent
    guard = ToolGuard(base)
    result = scan_project(str(base / "demo_target_app"), guard)
    rule_ids = {finding["rule"] for finding in result["findings"]}
    assert "SQLI" in rule_ids
    assert "WEAK_HASH" in rule_ids
    assert "SHELL" in rule_ids
    assert "DEBUG" in rule_ids
    assert "SECRET" in rule_ids


def test_firewall_denies_directory_traversal():
    with TemporaryDirectory() as td:
        base = Path(td) / "approved"
        base.mkdir()
        guard = ToolGuard(base)
        try:
            guard.validate_directory("../outside")
            assert False, "Directory traversal should be denied"
        except FirewallDenied:
            pass


def test_unauthorized_tool_is_denied():
    base = Path(__file__).resolve().parent
    guard = ToolGuard(base)
    try:
        guard.execute("shell", "READ", {"command": "whoami"}, lambda _: "bad")
        assert False, "Unauthorized tool should be denied"
    except FirewallDenied:
        pass


def test_demo_reset_restores_vulnerable_template(tmp_path, monkeypatch):
    import reset_demo

    target = tmp_path / "demo_target_app"
    target.mkdir()
    (target / "app.py").write_text("changed", encoding="utf-8")
    (target / "requirements.txt").write_text("changed", encoding="utf-8")

    monkeypatch.setattr(reset_demo, "TARGET_DIR", target)
    monkeypatch.setattr(reset_demo, "TEMPLATES_DIR", tmp_path / "demo_templates")

    result = reset_demo.reset_demo_repository()

    assert result["status"] == "restored"
    assert set(result["restored_files"]) == {"app.py", "requirements.txt"}
    assert "app.config" in (target / "app.py").read_text(encoding="utf-8")
    assert "Flask==" in (target / "requirements.txt").read_text(encoding="utf-8")
