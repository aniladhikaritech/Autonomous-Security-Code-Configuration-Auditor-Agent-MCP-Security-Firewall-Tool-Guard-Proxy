# SentinelForge AI — Streamlit Security Auditor

A focused MVP implementation of a Gemini-powered security auditor with:

- Read-only static scanner
- MCP-style tool functions
- Tool-Guard workspace and permission enforcement
- OSV dependency inspection
- Real Gemini structured analysis and patch generation
- Side-by-side patch review
- Explicit developer approval and atomic file writes
- SHA-256 stale-patch protection and backups

## Setup

```powershell
Copy-Item .env.example .env
python -m pip install -r requirements.txt
```

Set `GEMINI_API_KEY` in `.env`. The app remains honest and reports Gemini unavailable when no key is configured. Never commit `.env`.

Set an approval token before enabling patch writes:

```text
SENTINELFORGE_APPROVAL_TOKEN=choose-a-long-random-token
```

## Run

```powershell
streamlit run app.py
```

Open the Streamlit URL, run a scan, select a finding, generate a patch, review the diff, and explicitly approve or reject it.

Use **Reset Demo Repository** in the sidebar to restore the intentionally vulnerable demo files to their pristine state and clear the current session. This reset is local and non-destructive to the rest of the workspace.

## Publish and host

GitHub hosts the source repository; GitHub Pages cannot run this Python/Streamlit application. To host the interactive app, deploy the public repository through [Streamlit Community Cloud](https://share.streamlit.io/):

1. Create a new app and select this repository, branch `main`, and `app.py`.
2. Add `GEMINI_API_KEY`, `GEMINI_MODEL`, and `SENTINELFORGE_APPROVAL_TOKEN` under the app's **Secrets** settings.
3. Keep secrets in the hosting provider's secret store, never in the repository.

The demo target contains intentional vulnerabilities and synthetic dummy credentials. It is for scanning demonstrations only and must not be deployed as a running web service.
