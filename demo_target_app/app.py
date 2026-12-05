from flask import Flask, request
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
