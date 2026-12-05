# Autonomous Security Code & Configuration Auditor Agent

**MCP Security Firewall & Tool-Guard Proxy**

An interactive Streamlit security-auditing demo. It scans an approved local project, checks pinned dependencies with OSV, and can request Gemini-assisted triage and patch proposals. Patch changes are shown for human review and require an approval token before application.

## Features

- Read-only static checks for SQL injection patterns, unsafe shell execution, weak hashes, debug mode, hardcoded credentials, and unsafe deserialization.
- Tool-Guard limits scanning and file access to the approved demo workspace.
- Dependency vulnerability lookup through the OSV API.
- Optional Gemini analysis and patch proposals.
- Side-by-side patch review, explicit approval, stale-file hash checks, and backups.
- No automatic source-code changes: review and approve each proposal yourself.

## Project structure

```text
sec-auditor-agent/
|-- .env.example             # Safe template; copy to local .env
|-- .env                     # Local secrets only; ignored by Git
|-- .gitignore
|-- .streamlit/
|   \-- config.toml
|-- requirements.txt
|-- firewall.py              # Workspace boundary and Tool-Guard policy
|-- mcp_server.py            # Scan, dependency inspection, and file-list tools
|-- agent.py                 # Gemini analysis and patch proposals
|-- app.py                   # Streamlit UI and approval workflow
|-- reset_demo.py            # Restore the demo target
|-- test_app.py
|-- README.md
\-- demo_target_app/         # Synthetic, intentionally vulnerable demo target
    |-- app.py
    \-- requirements.txt
```

The `.env` file is created locally from `.env.example` and is not part of the public repository. Never put API keys or approval tokens in committed files.

## Requirements

- Python 3.10 or later
- Internet access for OSV lookups
- A Gemini API key only if you want AI analysis and patch proposals

## Local setup

From the project directory, run:

```powershell
Copy-Item .env.example .env
python -m pip install -r requirements.txt
```

Edit `.env` and set your Gemini key and a long, private approval token:

```text
GEMINI_API_KEY=your-gemini-api-key
GEMINI_MODEL=gemini-2.5-flash
SENTINELFORGE_APPROVAL_TOKEN=your-long-random-approval-token
```

Gemini features remain unavailable until a key is configured. Patch application remains disabled until an approval token is configured. Keep `.env` private and never commit it.

## Run

```powershell
streamlit run app.py
```

Open the local Streamlit URL, then:

1. Select **Agent Workspace** and run the bounded audit workflow.
2. Review scan findings and dependency results.
3. Generate a patch proposal for a finding, then inspect it under **Patch Approval**.
4. Enter your approval token to apply the reviewed patch, or reject it.

Use **Reset Demo Repository** to restore the intentionally vulnerable sample files. This is a local demo utility and only resets files in `demo_target_app`.

## Tests

```powershell
python -m pytest -q
```

## Hosting

GitHub hosts the source code, but GitHub Pages does not run Python or Streamlit apps. To publish an interactive instance, deploy this repository with [Streamlit Community Cloud](https://share.streamlit.io/), selecting branch `main` and `app.py`.

Add `GEMINI_API_KEY`, `GEMINI_MODEL`, and `SENTINELFORGE_APPROVAL_TOKEN` using the host's **Secrets** settings. Do not commit or expose secrets. Only deploy the auditor UI; the demo target contains intentional vulnerabilities and synthetic dummy credentials and must never be run as a public service.

## Limitations

This is a demo auditor, not a substitute for a complete security review. Static rules may miss issues or report false positives. Gemini output is untrusted advice and must be reviewed. OSV checks require network access.
