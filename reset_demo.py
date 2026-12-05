from __future__ import annotations

from pathlib import Path
import shutil


BASE_DIR = Path(__file__).resolve().parent
TARGET_DIR = BASE_DIR / "demo_target_app"
TEMPLATES_DIR = BASE_DIR / "demo_templates"

TEMPLATE_FILES = {
    "app.py": """from flask import Flask, request
import hashlib
import subprocess
import sqlite3
import pickle

app = Flask(__name__)
app.config["DEBUG"] = True
API_TOKEN = "demo_synthetic_api_token_123456"

@app.route("/login")
def login():
    username = request.args.get("username", "")
    password = request.args.get("password", "")
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    conn = sqlite3.connect("demo.db")
    result = conn.execute(query).fetchone()
    weak_hash = hashlib.md5(password.encode()).hexdigest()
    return {"user": result, "hash": weak_hash}

@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.run("ping " + host, shell=True, capture_output=True, text=True).stdout

@app.route("/import", methods=["POST"])
def import_session():
    return str(pickle.loads(request.data))
""",
    "requirements.txt": """Flask==2.0.1
Werkzeug==2.0.1
requests==2.25.1
""",
}


def reset_demo_repository() -> dict:
    """Restore the demo target from in-repository pristine templates."""
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

    restored_files: list[str] = []
    for relative_name, template_content in TEMPLATE_FILES.items():
        template_path = TEMPLATES_DIR / relative_name
        template_path.write_text(template_content, encoding="utf-8")
        target_path = TARGET_DIR / relative_name
        shutil.copyfile(template_path, target_path)
        restored_files.append(relative_name)

    return {
        "status": "restored",
        "target": str(TARGET_DIR),
        "restored_files": restored_files,
    }
