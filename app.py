from __future__ import annotations

from pathlib import Path
import difflib
from html import escape
import os
import sys
import tempfile
from datetime import datetime

import streamlit as st

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from agent import analyze_findings, gemini_status, propose_patch, setting
from firewall import FirewallDenied, ToolGuard, sha256_text
from mcp_server import inspect_deps, list_project_files, scan_project
from reset_demo import reset_demo_repository


BASE_DIR = Path(__file__).resolve().parent
TARGET_DIR = BASE_DIR / "demo_target_app"

st.set_page_config(
    page_title="SentinelForge AI",
    page_icon="🛡",
    layout="wide",
)

st.markdown(
    """
    <style>
    :root {
      --navy-950:#050914;
      --navy-900:#08111f;
      --navy-850:#0b1628;
      --navy-800:#101d32;
      --border:#1d2b43;
      --text:#edf5ff;
      --muted:#8d9bb0;
      --cyan:#23d3ee;
      --blue:#4f86ff;
    }
    .stApp {
      background:
        radial-gradient(circle at 72% -12%, rgba(28,125,181,.14), transparent 28rem),
        linear-gradient(rgba(30,41,59,.10) 1px, transparent 1px),
        linear-gradient(90deg, rgba(30,41,59,.10) 1px, transparent 1px),
        #060b16;
      background-size:auto,48px 48px,48px 48px,auto;
      color:var(--text);
    }
    [data-testid="stSidebar"] {
      background:rgba(7,13,25,.96);
      border-right:1px solid var(--border);
    }
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] span {
      color:#9aa9bc;
    }
    [data-testid="stSidebar"] .stRadio label {
      min-height:44px;
      align-items:center;
      border:1px solid transparent;
      border-radius:8px;
      padding:8px 10px;
      margin:2px 0;
      color:#9aa9bc;
    }
    [data-testid="stSidebar"] .stRadio label:has(input:checked) {
      color:#67e8f9;
      background:linear-gradient(90deg,rgba(8,145,178,.16),rgba(14,165,233,.04));
      border-color:rgba(34,211,238,.16);
    }
    [data-testid="stSidebar"] .stRadio [data-testid="stMarkdownContainer"] p {
      font-size:13px;
      margin:0;
    }
    [data-testid="stSidebar"] .stRadio [data-testid="stMarkdownContainer"] {
      width:100%;
    }
    [data-testid="stSidebar"] hr { border-color:var(--border); }
    .block-container { max-width:1320px; padding-top:2.2rem; padding-bottom:3rem; }
    h1,h2,h3 { color:var(--text) !important; letter-spacing:-.025em; }
    h1 { font-size:28px !important; }
    h2 { font-size:17px !important; }
    h3 { font-size:15px !important; }
    .stCaption,.stMarkdown p { color:#98a6ba; }
    [data-testid="stMetric"] {
      background:rgba(12,21,38,.92);
      border:1px solid var(--border);
      border-radius:10px;
      padding:16px 18px;
      min-height:104px;
      box-shadow:0 12px 32px rgba(0,0,0,.10);
    }
    [data-testid="stMetricLabel"] { color:#8d9bb0; font-size:11px; text-transform:none; }
    [data-testid="stMetricValue"] { color:#edf5ff; font-size:25px; }
    [data-testid="stExpander"] {
      background:rgba(12,21,38,.76);
      border:1px solid var(--border);
      border-radius:9px;
      margin-bottom:8px;
    }
    [data-testid="stExpander"] summary { color:#cbd7e7; }
    .stDataFrame, [data-testid="stDataFrame"] {
      border:1px solid var(--border);
      border-radius:9px;
      overflow:hidden;
    }
    .stButton button, [data-testid="stBaseButton-primary"] button {
      border-radius:7px;
      border:1px solid #24768d;
      background:linear-gradient(135deg,#08779a,#0e9eb7);
      color:white;
      height:42px;
      font-weight:700;
      box-shadow:0 8px 22px rgba(8,145,178,.12);
    }
    .stButton button:hover { border-color:#38d3ec; color:white; }
    .stButton button[kind="secondary"] {
      background:#111c30;
      border-color:#2a3a55;
    }
    .stTextInput input {
      background:#0b1424;
      border:1px solid #263650;
      color:#edf5ff;
      border-radius:7px;
    }
    .stSelectbox [data-baseweb="select"] > div {
      background:#0b1424;
      border:1px solid #263650;
      color:#edf5ff;
    }
    .stCodeBlock, pre {
      background:#08101c !important;
      border:1px solid #1b2941;
      border-radius:8px;
    }
    .sf-page-head {
      display:flex; align-items:flex-end; justify-content:space-between;
      margin:0 0 20px; padding-bottom:16px; border-bottom:1px solid rgba(29,43,67,.72);
    }
    .sf-eyebrow { color:#22d3ee; font-size:10px; letter-spacing:.18em; font-weight:800; margin:0 0 5px; }
    .sf-title { color:#edf5ff; font-size:27px; line-height:1.1; font-weight:750; margin:0; }
    .sf-subtitle { color:#7f8da3; font-size:12px; margin:6px 0 0; }
    .sf-status {
      display:inline-flex; align-items:center; gap:7px; height:28px;
      border:1px solid #1f3f52; border-radius:99px; padding:0 10px;
      background:rgba(8,35,48,.70); color:#67e8f9; font-size:10px; font-weight:700;
    }
    .sf-status-dot { width:7px;height:7px;border-radius:50%;background:#22c55e;box-shadow:0 0 10px #22c55e; }
    .sf-panel {
      background:rgba(11,20,36,.88);
      border:1px solid var(--border);
      border-radius:10px;
      padding:18px;
      margin:8px 0 14px;
    }
    .sf-panel-head { display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #18243a;padding-bottom:12px;margin-bottom:12px; }
    .sf-panel-title { color:#dbe8f7;font-size:13px;font-weight:750;margin:0; }
    .sf-panel-sub { color:#697993;font-size:10px;margin:3px 0 0; }
    .sf-badge {
      display:inline-flex;height:22px;align-items:center;border-radius:5px;padding:0 8px;
      border:1px solid #334155;background:#172033;color:#cbd5e1;font-size:9px;font-weight:800;
    }
    .sf-badge.critical { color:#fda4af;background:#3f1724;border-color:#7f1d32; }
    .sf-badge.high { color:#fdba74;background:#3f2818;border-color:#9a4d1a; }
    .sf-badge.medium { color:#fde047;background:#3b3518;border-color:#854d0e; }
    .sf-badge.green { color:#86efac;background:#153326;border-color:#166534; }
    .sf-brand {
      display:flex;align-items:center;gap:10px;padding:4px 4px 16px;
    }
    .sf-brand-mark {
      width:38px;height:38px;display:grid;place-items:center;border-radius:9px;
      border:1px solid #164e63;background:linear-gradient(145deg,#0e7490,#172554);
      color:#67e8f9;font-size:19px;font-weight:800;
    }
    .sf-brand-name { color:#edf5ff;font-size:14px;font-weight:800;margin:0; }
    .sf-brand-tag { color:#64748b;font-size:9px;letter-spacing:.13em;margin-top:3px; }
    .sf-timeline-row { display:grid;grid-template-columns:70px 12px 1fr auto;gap:10px;align-items:center;padding:10px 4px;border-bottom:1px solid #18243a; }
    .sf-time { color:#64748b;font-family:monospace;font-size:10px; }
    .sf-dot { width:7px;height:7px;border-radius:50%;background:#22d3ee;box-shadow:0 0 8px rgba(34,211,238,.45); }
    .sf-activity b { color:#cbd7e7;font-size:11px; }
    .sf-activity p { color:#8796aa;font-size:11px;margin:3px 0 0; }
    .agent-canvas {
      padding:18px 14px;
      border:1px solid #1b2941;
      border-radius:9px;
      background:
        radial-gradient(circle at 1px 1px,rgba(117,145,176,.17) 1px,transparent 1.5px),
        linear-gradient(145deg,rgba(7,14,26,.98),rgba(9,19,34,.97));
      background-size:18px 18px,auto;
      overflow:hidden;
    }
    .agent-lane-label {
      display:flex;align-items:center;gap:8px;
      color:#71839d;font-size:9px;font-weight:800;letter-spacing:.13em;
      text-transform:uppercase;margin:0 0 12px;
    }
    .agent-lane-label:after { content:"";height:1px;background:#1d2b43;flex:1; }
    .agent-flow-row { display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:18px;margin-bottom:20px; }
    .agent-node {
      position:relative;min-width:0;min-height:110px;padding:12px 10px;
      border:1px solid #253651;border-radius:8px;
      background:linear-gradient(145deg,rgba(17,30,51,.97),rgba(10,19,34,.98));
      box-shadow:0 8px 18px rgba(0,0,0,.15);
    }
    .agent-node:not(:last-child):after {
      content:"›";position:absolute;right:-15px;top:40%;
      color:#4f86ff;font-size:22px;font-weight:400;
    }
    .agent-node-top { display:flex;align-items:center;justify-content:space-between;margin-bottom:9px; }
    .agent-node-icon {
      width:25px;height:25px;border:1px solid #28516a;border-radius:7px;
      display:grid;place-items:center;background:rgba(8,145,178,.12);color:#67e8f9;
      font-size:12px;font-weight:800;
    }
    .agent-node-state { color:#73839a;font-size:8px;font-weight:800;letter-spacing:.05em; }
    .agent-node.completed { border-color:#21654e; }
    .agent-node.completed .agent-node-state { color:#4ade80; }
    .agent-node.running { border-color:#187f98;box-shadow:0 0 18px rgba(34,211,238,.12); }
    .agent-node.running .agent-node-state { color:#67e8f9; }
    .agent-node.failed { border-color:#873043; }
    .agent-node.failed .agent-node-state { color:#fb7185; }
    .agent-node.unavailable { border-color:#766026; }
    .agent-node.unavailable .agent-node-state { color:#facc15; }
    .agent-node-title { color:#e0eafa;font-size:10px;font-weight:750;line-height:1.35; }
    .agent-node-tool { color:#4fb8d0;font-family:monospace;font-size:8px;line-height:1.4;margin-top:5px;overflow-wrap:anywhere; }
    .agent-node-result { color:#8191a7;font-size:9px;line-height:1.4;margin-top:5px; }
    .agent-branch {
      display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:18px;
      padding-top:16px;border-top:1px dashed #263650;
    }
    .agent-branch .agent-node { min-height:94px; }
    .agent-branch .agent-node:before {
      content:"";position:absolute;left:50%;top:-17px;height:16px;border-left:1px dashed #456285;
    }
    .agent-flow-foot { color:#657690;font-size:9px;margin:12px 0 0; }
    .agent-topology {
      display:grid;grid-template-columns:minmax(125px,.7fr) 26px minmax(155px,.8fr) 32px minmax(390px,2fr) 32px minmax(135px,.7fr);
      align-items:center;gap:4px;
    }
    .agent-topology .agent-node { min-height:104px; }
    .agent-coordinator { border-color:#286181;background:linear-gradient(145deg,rgba(13,46,66,.96),rgba(10,24,43,.98)); }
    .agent-coordinator .agent-node-icon { width:32px;height:32px;font-size:16px;background:rgba(8,145,178,.2); }
    .agent-flow-arrow { color:#4f86ff;font-size:22px;text-align:center;text-shadow:0 0 12px rgba(79,134,255,.55); }
    .agent-tool-cluster {
      position:relative;padding:14px;border:1px solid #253651;border-radius:9px;
      background:rgba(7,14,26,.76);
    }
    .agent-tool-cluster:before,.agent-tool-cluster:after {
      content:"";position:absolute;left:-18px;width:18px;border-top:1px solid #416186;
    }
    .agent-tool-cluster:before { top:32px; }
    .agent-tool-cluster:after { bottom:32px; }
    .agent-tool-label { color:#647891;font-size:8px;font-weight:800;letter-spacing:.13em;margin:0 0 10px;text-transform:uppercase; }
    .agent-tool-grid { display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px; }
    .agent-tool-grid .agent-node { min-height:96px;padding:10px; }
    .agent-tool-grid .agent-node:not(:last-child):after { display:none; }
    .agent-tool-grid .agent-node-icon { width:23px;height:23px; }
    .agent-remediation {
      display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:22px;
      position:relative;padding-top:22px;
    }
    .agent-remediation:before {
      content:"";position:absolute;left:12.5%;right:12.5%;top:8px;border-top:1px dashed #456285;
    }
    .agent-remediation .agent-node:before {
      content:"";position:absolute;left:50%;top:-15px;height:14px;border-left:1px dashed #456285;
    }
    .agent-help {
      margin-top:12px;padding:10px 12px;border-left:2px solid #22d3ee;
      background:rgba(8,29,43,.55);color:#8292a8;font-size:10px;line-height:1.55;
    }
    @media(max-width:900px) {
      .agent-flow-row,.agent-branch { grid-template-columns:repeat(2,minmax(0,1fr));gap:10px; }
      .agent-topology { grid-template-columns:1fr;gap:8px; }
      .agent-flow-arrow { transform:rotate(90deg);height:18px;line-height:18px; }
      .agent-tool-cluster:before,.agent-tool-cluster:after { display:none; }
      .agent-remediation { grid-template-columns:repeat(2,minmax(0,1fr));gap:12px; }
      .agent-remediation:before,.agent-remediation .agent-node:before { display:none; }
      .agent-node:not(:last-child):after { display:none; }
      .agent-branch .agent-node:before { display:none; }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

guard = ToolGuard(BASE_DIR)

if "findings" not in st.session_state:
    st.session_state.findings = []
if "scan_result" not in st.session_state:
    st.session_state.scan_result = None
if "patches" not in st.session_state:
    st.session_state.patches = {}
if "audit" not in st.session_state:
    st.session_state.audit = []
if "agent_steps" not in st.session_state:
    st.session_state.agent_steps = [
        {"name": "Workspace authorization", "tool": "list_project_files", "state": "waiting", "detail": "Validate workspace and enumerate supported files"},
        {"name": "Security scan", "tool": "scan_security_issues", "state": "waiting", "detail": "Run static analysis against approved project files"},
        {"name": "Dependency review", "tool": "inspect_dependencies", "state": "waiting", "detail": "Query OSV for pinned dependency versions"},
        {"name": "AI assessment", "tool": "Gemini", "state": "waiting", "detail": "Explain and prioritize evidence when API credentials are configured"},
    ]


def audit(action: str, detail: str):
    st.session_state.audit.insert(
        0,
        {
            "time": datetime.now().strftime("%H:%M:%S"),
            "action": action,
            "detail": detail,
        },
    )


def run_agent_workflow():
    steps = st.session_state.agent_steps
    for step in steps:
        step["state"] = "waiting"
        step["result"] = ""

    try:
        with st.status("Agent is coordinating the security audit…", expanded=True) as progress:
            steps[0]["state"] = "running"
            progress.write("Checking workspace boundary and listing eligible files.")
            files = guard.execute(
                "list_files",
                "READ",
                {"project_path": str(TARGET_DIR)},
                lambda args: list_project_files(args["project_path"], guard),
            )
            steps[0].update(state="completed", result=f"{files['count']} files in approved workspace")
            audit("MCP list_project_files", f"ALLOWED · {files['count']} files")
            progress.write(f"Workspace approved; enumerated {files['count']} supported files.")

            steps[1]["state"] = "running"
            progress.write("Running static security rules.")
            scan = guard.execute(
                "scan",
                "READ",
                {"project_path": str(TARGET_DIR)},
                lambda args: scan_project(args["project_path"], guard),
            )
            st.session_state.scan_result = scan
            st.session_state.findings = scan["findings"]
            steps[1].update(
                state="completed",
                result=f"{scan['files_scanned']} files scanned · {len(scan['findings'])} findings",
            )
            audit("MCP scan_security_issues", f"ALLOWED · {len(scan['findings'])} findings")
            progress.write(f"Scan complete; found {len(scan['findings'])} findings.")

            steps[2]["state"] = "running"
            progress.write("Inspecting dependency manifest with OSV.")
            deps = guard.execute(
                "inspect_deps",
                "READ",
                {"manifest_path": str(TARGET_DIR / "requirements.txt")},
                lambda args: inspect_deps(args["manifest_path"], guard),
            )
            st.session_state.dep_result = deps
            if deps["status"] == "unavailable":
                steps[2].update(state="unavailable", result=deps.get("message", "OSV service unavailable"))
                audit("MCP inspect_dependencies", "UNAVAILABLE · OSV request failed")
            else:
                count = len(deps.get("vulnerabilities", []))
                steps[2].update(state="completed", result=f"{count} vulnerability records returned")
                audit("MCP inspect_dependencies", f"ALLOWED · {count} vulnerability records")
            progress.write(f"Dependency check status: {deps['status']}.")

            steps[3]["state"] = "running"
            progress.write("Requesting Gemini assessment, if configured.")
            ai = analyze_findings(scan["findings"])
            st.session_state.ai_analysis = ai
            if ai["status"] == "completed":
                steps[3].update(state="completed", result=ai.get("message", "Gemini assessment completed"))
            else:
                steps[3].update(state="unavailable", result=ai.get("message", "Gemini not configured"))
            audit("Gemini analysis", ai["status"].upper())
            progress.write(f"AI analysis status: {ai['status']}.")
            progress.update(label="Security audit workflow finished", state="complete", expanded=False)
    except Exception as exc:
        for step in steps:
            if step["state"] == "running":
                step.update(state="failed", result=str(exc))
                audit(f"{step['tool']} failed", str(exc))
                break
        st.error(f"Agent workflow stopped: {exc}")


def page_header(eyebrow: str, title: str, subtitle: str):
    st.markdown(
        f"""
        <div class="sf-page-head">
          <div>
            <p class="sf-eyebrow">{eyebrow}</p>
            <div class="sf-title">{title}</div>
            <p class="sf-subtitle">{subtitle}</p>
          </div>
          <div class="sf-status"><span class="sf-status-dot"></span>LOCAL SYSTEM ACTIVE</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def panel_header(title: str, subtitle: str):
    st.markdown(
        f"""
        <div class="sf-panel-head">
          <div>
            <p class="sf-panel-title">{title}</p>
            <p class="sf-panel-sub">{subtitle}</p>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge(severity: str):
    css = str(severity).lower()
    css = "critical" if "critical" in css else "high" if "high" in css else "medium" if "medium" in css else "green" if css in {"applied", "allowed", "completed"} else ""
    return f'<span class="sf-badge {css}">{severity}</span>'


def flow_node(title: str, tool: str, result: str, state: str, icon: str) -> str:
    safe_state = state if state in {"waiting", "running", "completed", "unavailable", "failed"} else "waiting"
    return (
        f'<div class="agent-node {safe_state}">'
        f'<div class="agent-node-top"><span class="agent-node-icon">{escape(icon)}</span>'
        f'<span class="agent-node-state">{safe_state.upper()}</span></div>'
        f'<div class="agent-node-title">{escape(title)}</div>'
        f'<div class="agent-node-tool">{escape(tool)}</div>'
        f'<div class="agent-node-result">{escape(result)}</div></div>'
    )


with st.sidebar:
    st.markdown(
        """
        <div class="sf-brand">
          <div class="sf-brand-mark">S</div>
          <div>
            <p class="sf-brand-name">SentinelForge</p>
            <div class="sf-brand-tag">AI SECURITY</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    page = st.radio(
        "Navigation",
        ["Agent Workspace", "Dashboard", "Security Scan", "Findings", "Patch Approval", "Tool Activity"],
        label_visibility="collapsed",
    )
    st.divider()
    gemini = gemini_status()
    st.markdown("**Gemini**")
    st.caption("Configured" if gemini["configured"] else "API key unavailable")
    st.markdown("**Firewall**")
    st.caption("Approved workspace: demo_target_app")
    st.divider()
    st.markdown("**Demo Repository**")
    if st.button("Reset Demo Repository", use_container_width=True):
        result = reset_demo_repository()
        st.session_state.findings = []
        st.session_state.scan_result = None
        st.session_state.patches = {}
        st.session_state.agent_steps = [
            {"name": "Workspace authorization", "tool": "list_project_files", "state": "waiting", "detail": "Validate workspace and enumerate supported files"},
            {"name": "Security scan", "tool": "scan_security_issues", "state": "waiting", "detail": "Run static analysis against approved project files"},
            {"name": "Dependency review", "tool": "inspect_dependencies", "state": "waiting", "detail": "Query OSV for pinned dependency versions"},
            {"name": "AI assessment", "tool": "Gemini", "state": "waiting", "detail": "Explain and prioritize evidence when API credentials are configured"},
        ]
        st.session_state.audit = [{
            "time": datetime.now().strftime("%H:%M:%S"),
            "action": "Demo reset",
            "detail": f"Restored {len(result['restored_files'])} pristine demo files",
        }]
        st.success("Demo repository reset successfully")


if page == "Agent Workspace":
    page_header(
        "AGENTIC SECURITY OPERATIONS",
        "Agent Workspace",
        "The agent plans and runs bounded tools; you retain control of every write",
    )
    steps = st.session_state.agent_steps
    tool_nodes = [
        flow_node(
            "01 · Workspace gate",
            steps[0]["tool"],
            steps[0].get("result") or "Confine access to approved project",
            steps[0]["state"],
            "⌂",
        ),
        flow_node(
            "02 · Code security scan",
            steps[1]["tool"],
            steps[1].get("result") or "Secrets · AST · configuration",
            steps[1]["state"],
            "⌕",
        ),
        flow_node(
            "03 · Dependency intelligence",
            steps[2]["tool"],
            steps[2].get("result") or "OSV vulnerability lookup",
            steps[2]["state"],
            "◈",
        ),
        flow_node(
            "04 · Gemini analyst",
            steps[3]["tool"],
            steps[3].get("result") or "Evidence-based triage (optional)",
            steps[3]["state"],
            "✦",
        ),
    ]
    report_state = "completed" if st.session_state.scan_result else "waiting"
    report_result = (
        f"{len(st.session_state.findings)} findings · "
        f"{st.session_state.scan_result['files_scanned']} files"
        if st.session_state.scan_result
        else "Waiting for the audit run"
    )
    report_node = flow_node(
        "Security report",
        "Findings + audit trace",
        report_result,
        report_state,
        "▤",
    )

    panel_header(
        "Agentic workflow map",
        "This section shows the audit path, real tool status, results, and where developer action is required.",
    )
    st.markdown(
        """
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0 16px">
          <span class="sf-badge green">READ · inspect only</span>
          <span class="sf-badge green">SCAN · run analyzers</span>
          <span class="sf-badge">PROPOSE · queue a reviewed diff</span>
          <span class="sf-badge critical">APPLY · developer approval</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    patches = list(st.session_state.patches.values())
    pending_count = sum(p["status"] == "pending" for p in patches)
    applied_count = sum(p["status"] == "applied" for p in patches)
    rejected_count = sum(p["status"] in {"rejected", "stale"} for p in patches)
    proposal_state = "completed" if patches else "waiting"
    approval_state = "running" if pending_count else "completed" if rejected_count or applied_count else "waiting"
    apply_state = "completed" if applied_count else "waiting"
    remediation_nodes = [
        flow_node(
            "Finding selected",
            "Vulnerabilities",
            f"{len(st.session_state.findings)} available" if st.session_state.scan_result else "Awaiting scan",
            report_state,
            "⚑",
        ),
        flow_node(
            "Patch proposal",
            "Gemini · PROPOSE",
            f"{len(patches)} proposal(s)" if patches else "Generate from a finding",
            proposal_state,
            "⌘",
        ),
        flow_node(
            "Developer review",
            "Human approval gate",
            f"{pending_count} pending" if pending_count else f"{rejected_count} rejected" if rejected_count else "Awaiting proposal",
            approval_state,
            "◎",
        ),
        flow_node(
            "Apply & verify",
            "SHA-256 · atomic write",
            f"{applied_count} applied" if applied_count else "Never automatic",
            apply_state,
            "✓",
        ),
    ]
    workflow_canvas = (
        '<div class="agent-canvas">'
        '<div class="agent-lane-label">01 · Agent orchestration</div>'
        '<div class="agent-topology">'
        + flow_node("Audit request", "Manual operator trigger", "You start each run", "waiting", "▶")
        + '<div class="agent-flow-arrow">→</div>'
        + flow_node("Tool-Guard", "Policy boundary", "Paths + permissions checked", steps[0]["state"], "⛨")
        + '<div class="agent-flow-arrow">→</div>'
        + '<div class="agent-node agent-coordinator">'
        + '<div class="agent-node-top"><span class="agent-node-icon">◎</span>'
        + '<span class="agent-node-state">BOUNDED</span></div>'
        + '<div class="agent-node-title">Audit coordinator</div>'
        + '<div class="agent-node-tool">SentinelForge agent</div>'
        + '<div class="agent-node-result">Runs a bounded tool sequence; no shell or file-write tool</div></div>'
        + '<div class="agent-flow-arrow">→</div>'
        + '<div class="agent-tool-cluster"><div class="agent-tool-label">Guarded tools · executed in sequence</div>'
        + '<div class="agent-tool-grid">' + "".join(tool_nodes) + "</div></div>"
        + '<div class="agent-flow-arrow">→</div>'
        + report_node
        + "</div>"
        + '<div class="agent-lane-label" style="margin-top:24px">02 · Human-controlled remediation</div>'
        + '<div class="agent-remediation">' + "".join(remediation_nodes) + "</div>"
        + '<div class="agent-help"><b>यो section केका लागि?</b> Agent ले कुन tool कुन क्रममा चलायो र के नतिजा आयो हेर्नुहोस्। '
        + 'Finding खोल्दै patch प्रस्ताव गर्नुहोस्; diff जाँचेर मात्रै Patch Approval बाट approve/reject गर्नुहोस्। '
        + 'Agent ले आफैं source file लेख्न वा approve गर्न सक्दैन.</div>'
        + "</div>"
    )
    st.markdown(workflow_canvas, unsafe_allow_html=True)

    run_col, output_col = st.columns([1, 2])
    with run_col:
        if st.button("▶  Run Agent Audit", type="primary", use_container_width=True):
            run_agent_workflow()
    with output_col:
        if st.session_state.scan_result:
            st.caption(
                f"Latest run: {st.session_state.scan_result['files_scanned']} files scanned · "
                f"{len(st.session_state.findings)} findings · "
                f"Gemini {st.session_state.get('ai_analysis', {}).get('status', 'not run')}"
            )
        else:
            st.caption("No run yet. Start the agent to populate workflow node states with actual results.")

    if st.session_state.get("ai_analysis", {}).get("analysis"):
        with st.expander("Gemini assessment"):
            st.json(st.session_state.ai_analysis["analysis"])


elif page == "Dashboard":
    page_header(
        "SECURITY OVERVIEW",
        "Command Center",
        "Controlled AI autonomy with human-approved remediation",
    )

    col1, col2, col3, col4 = st.columns(4)
    findings = st.session_state.findings
    col1.metric("Active findings", len(findings))
    col2.metric("Critical findings", sum(f["severity"] == "Critical" for f in findings))
    col3.metric("High findings", sum(f["severity"] == "High" for f in findings))
    col4.metric("Pending patches", sum(p["status"] == "pending" for p in st.session_state.patches.values()))

    left, right = st.columns([1.4, 1])
    with left:
        st.markdown('<div class="sf-panel">', unsafe_allow_html=True)
        panel_header("Project Health", "Latest demo target assessment")
        if st.session_state.scan_result:
            st.progress(min(1.0, max(0.0, 1 - len(findings) / 20)))
            st.caption(f"{st.session_state.scan_result['files_scanned']} files scanned")
        else:
            st.info("Run a security scan to generate real project metrics.")
        st.markdown("</div>", unsafe_allow_html=True)
    with right:
        st.markdown('<div class="sf-panel">', unsafe_allow_html=True)
        panel_header("Recent Security Activity", "Actual local execution events")
        if st.session_state.audit:
            for entry in st.session_state.audit[:6]:
                st.markdown(
                    f'<div class="sf-timeline-row"><span class="sf-time">{entry["time"]}</span>'
                    f'<span class="sf-dot"></span><div class="sf-activity"><b>{entry["action"]}</b>'
                    f'<p>{entry["detail"]}</p></div>{severity_badge(entry["detail"].upper())}</div>',
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No tool activity yet.")
        st.markdown("</div>", unsafe_allow_html=True)


elif page == "Security Scan":
    page_header(
        "SECURITY SCANS",
        "Audit Execution",
        "Static analysis and OSV dependency inspection through Tool-Guard",
    )

    run_col, attack_col = st.columns([1, 1])
    with run_col:
        run_scan = st.button("Run Demo Security Scan", type="primary", use_container_width=True)
    with attack_col:
        rogue_test = st.button("Simulate Path Traversal Attack", use_container_width=True)

    if rogue_test:
        try:
            guard.validate_directory("../.env")
        except FirewallDenied as exc:
            audit("Firewall path check", "DENIED")
            st.error(f"Firewall blocked: {exc}")
        else:
            audit("Firewall path check", "Unexpected ALLOWED")
            st.warning("Unexpected firewall outcome.")

    if run_scan:
        run_agent_workflow()

    if st.session_state.scan_result:
        result = st.session_state.scan_result
        c1, c2, c3 = st.columns(3)
        c1.metric("Files scanned", result["files_scanned"])
        c2.metric("Findings", len(result["findings"]))
        c3.metric("Project", "demo_target_app")

        deps = getattr(st.session_state, "dep_result", None)
        st.subheader("Dependency Analysis")
        if deps:
            if deps["status"] == "unavailable":
                st.warning(deps["message"])
            else:
                vulnerabilities = deps.get("vulnerabilities", [])
                st.write(f"{len(vulnerabilities)} dependency vulnerability records")
                for vuln in vulnerabilities:
                    st.write(
                        f"- **{vuln['package']} {vuln['installed_version']}** "
                        f"`{vuln['vulnerability_id']}`"
                    )


elif page == "Findings":
    page_header(
        "VULNERABILITY MANAGEMENT",
        "Security Findings",
        "Investigate evidence, impact, and remediation recommendations",
    )
    if not st.session_state.findings:
        st.markdown('<div class="sf-panel">', unsafe_allow_html=True)
        panel_header("No findings loaded", "Run a real security scan to populate this view")
        st.info("Select **Security Scan** and run the demo target scan.")
        st.markdown("</div>", unsafe_allow_html=True)
    else:
        severity_filter = st.selectbox("Severity", ["All", "Critical", "High", "Medium", "Low"])
        for finding in st.session_state.findings:
            if severity_filter != "All" and finding["severity"] != severity_filter:
                continue
            with st.expander(f"{finding['severity']} — {finding['title']} ({finding['file']}:{finding['line']})"):
                st.markdown(f"**Finding ID:** `{finding['id']}`")
                st.markdown(f"**Evidence:** `{finding['evidence']}`")
                st.markdown(f"**Impact:** {finding['description']}")
                st.markdown(f"**Recommendation:** {finding['remediation']}")
                if st.button("Generate patch", key=f"generate-{finding['id']}"):
                    try:
                        target = guard.validate_file(TARGET_DIR / finding["file"])
                        source = target.read_text(encoding="utf-8")
                        patch_data = guard.execute(
                            "propose_patch",
                            "PROPOSE",
                            {"finding": finding, "source": source},
                            lambda args: propose_patch(args["finding"], args["source"]),
                        )
                        proposed = patch_data["proposed_code"]
                        diff = difflib.unified_diff(
                            source.splitlines(),
                            proposed.splitlines(),
                            fromfile=finding["file"],
                            tofile=finding["file"],
                            lineterm="",
                        )
                        patch_id = f"patch-{len(st.session_state.patches) + 1}"
                        st.session_state.patches[patch_id] = {
                            "id": patch_id,
                            "finding": finding,
                            "file": str(target),
                            "relative_file": finding["file"],
                            "original": source,
                            "proposed": proposed,
                            "original_sha256": sha256_text(source),
                            "unified_diff": "\n".join(diff),
                            "explanation": patch_data["explanation"],
                            "expected_improvement": patch_data["expected_improvement"],
                            "status": "pending",
                        }
                        audit("Patch proposed", f"{patch_id} for {finding['id']}")
                        st.success("Patch generated. Open Patch Approval.")
                    except RuntimeError as exc:
                        st.error(str(exc))
                    except FirewallDenied as exc:
                        st.error(str(exc))


elif page == "Patch Approval":
    page_header(
        "HUMAN-IN-THE-LOOP",
        "Patch Approval",
        "Review every change; source files remain untouched until approval",
    )
    pending = [p for p in st.session_state.patches.values() if p["status"] == "pending"]
    if not pending:
        st.info("No pending patches.")
    for patch in pending:
        st.markdown(f"### {patch['finding']['title']}")
        st.caption(f"{patch['id']} · {patch['relative_file']} · Finding {patch['finding']['id']}")
        st.markdown(patch["explanation"])

        original_lines = patch["original"].splitlines()
        proposed_lines = patch["proposed"].splitlines()
        sm = difflib.SequenceMatcher(None, original_lines, proposed_lines)
        left_rows, right_rows = [], []
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag in {"replace", "delete"}:
                left_rows.extend([f"- {line}" for line in original_lines[i1:i2]])
            if tag in {"replace", "insert"}:
                right_rows.extend([f"+ {line}" for line in proposed_lines[j1:j2]])
            if tag == "equal":
                left_rows.extend([f"  {line}" for line in original_lines[i1:i2]])
                right_rows.extend([f"  {line}" for line in proposed_lines[j1:j2]])

        left, right = st.columns(2)
        with left:
            st.markdown("**Before**")
            st.code("\n".join(left_rows), language="python")
        with right:
            st.markdown("**After**")
            st.code("\n".join(right_rows), language="python")

        approval_token = st.text_input(
            "Developer approval token",
            type="password",
            key=f"token-{patch['id']}",
        )
        b1, b2 = st.columns(2)
        with b1:
            if st.button("Approve & Apply", type="primary", key=f"approve-{patch['id']}"):
                expected = setting("SENTINELFORGE_APPROVAL_TOKEN")
                if not expected:
                    st.error("Patch approval is disabled. Configure SENTINELFORGE_APPROVAL_TOKEN first.")
                    audit("Patch approval", f"{patch['id']} DENIED · no approval token configured")
                elif approval_token != expected:
                    st.error("Approval denied: invalid developer token")
                    audit("Patch approval", f"{patch['id']} DENIED")
                else:
                    target = guard.validate_file(patch["file"])
                    live = target.read_text(encoding="utf-8")
                    if sha256_text(live) != patch["original_sha256"]:
                        patch["status"] = "stale"
                        audit("Patch approval", f"{patch['id']} REJECTED stale hash")
                        st.error("Patch rejected: source changed since proposal")
                    else:
                        backup_dir = BASE_DIR / ".backups" / patch["id"]
                        backup_dir.mkdir(parents=True, exist_ok=True)
                        (backup_dir / target.name).write_text(live, encoding="utf-8")
                        fd, temp_name = tempfile.mkstemp(prefix=".patch-", dir=str(target.parent))
                        try:
                            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                                handle.write(patch["proposed"])
                                handle.flush()
                                os.fsync(handle.fileno())
                            os.replace(temp_name, target)
                        finally:
                            if os.path.exists(temp_name):
                                os.unlink(temp_name)
                        patch["status"] = "applied"
                        audit("Patch applied", f"{patch['id']} written atomically")
                        st.success("Approved patch applied. Run a new scan.")
        with b2:
            if st.button("Reject", key=f"reject-{patch['id']}"):
                patch["status"] = "rejected"
                audit("Patch rejected", patch["id"])
                st.info("Patch rejected; source file was not modified.")


elif page == "Tool Activity":
    page_header(
        "MCP + FIREWALL",
        "Execution Trace",
        "Real Tool-Guard decisions and agent activity",
    )
    st.markdown('<div class="sf-panel">', unsafe_allow_html=True)
    panel_header("Live Execution Log", "Ordered from newest to oldest")
    if st.session_state.audit:
        for entry in st.session_state.audit:
            is_denied = "DENIED" in entry["detail"].upper()
            badge = severity_badge("DENIED" if is_denied else "ALLOWED")
            st.markdown(
                f'<div class="sf-timeline-row"><span class="sf-time">{entry["time"]}</span>'
                f'<span class="sf-dot"></span><div class="sf-activity"><b>{entry["action"]}</b>'
                f'<p>{entry["detail"]}</p></div>{badge}</div>',
                unsafe_allow_html=True,
            )
    else:
        st.info("Run a scan or simulate a firewall attack to generate trace events.")
    st.markdown("</div>", unsafe_allow_html=True)
    if not st.session_state.audit:
        st.info("Run a scan to generate real tool events.")
