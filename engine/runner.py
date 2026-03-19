"""
Pipeline Runner — lightweight Flask API on the HOST (port 9999).
Runs Prowler scans, Cartography discovery, and pipelines as subprocesses,
streams logs via SSE.

Start:
  cd /path/to/Synapse
  export $(grep -v '^#' .env | xargs)
  riskenv/bin/python engine/runner.py
"""

import os
import uuid
import subprocess
import threading
import time
from collections import deque
from flask import Flask, jsonify, Response, stream_with_context, request
from flask_cors import CORS

# ── Load .env into os.environ at startup ──────────────────────────────────────
# Ensures NEO4J_PASSWORD, DOJO_API_TOKEN, AWS keys etc. are always available
# to subprocesses even if the runner was not started via run.sh.
_ENV_FILE_LOAD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
if os.path.exists(_ENV_FILE_LOAD):
    with open(_ENV_FILE_LOAD) as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _key, _val = _line.split("=", 1)
                os.environ.setdefault(_key.strip(), _val.strip())

app = Flask(__name__)
CORS(app)

ENGINE_DIR   = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR     = os.path.join(ENGINE_DIR, "..")
ENV_FILE     = os.path.join(ROOT_DIR, ".env")
PYTHON       = os.path.join(ROOT_DIR, "riskenv", "bin", "python")
PROWLER      = os.path.join(ROOT_DIR, "riskenv", "bin", "prowler")
CARTOGRAPHY  = os.path.join(ROOT_DIR, "riskenv", "bin", "cartography")
PROWLER_OUT  = "/tmp/prowler_out"

AWS_SCAN_FILE    = f"{PROWLER_OUT}/prowler_full.ocsf.json"
GITHUB_SCAN_FILE = f"{PROWLER_OUT}/prowler_github.ocsf.json"

runs: dict = {}
runs_lock = threading.Lock()


# ── Preflight checks ──────────────────────────────────────────────────────────

@app.route("/preflight/aws")
def preflight_aws():
    has_key = bool(os.getenv("AWS_ACCESS_KEY_ID")) and bool(os.getenv("AWS_SECRET_ACCESS_KEY"))
    checks = [
        {"id": "prowler",   "label": "Prowler installed",                          "ok": os.path.exists(PROWLER)},
        {"id": "aws_auth",  "label": "AWS credentials set (Access Key ID + Secret)", "ok": has_key},
        {"id": "aws_region","label": f"AWS region set ({os.getenv('AWS_DEFAULT_REGION','—')})", "ok": bool(os.getenv("AWS_DEFAULT_REGION"))},
        {"id": "scan_file", "label": "Prowler AWS scan output exists",              "ok": os.path.exists(AWS_SCAN_FILE)},
        {"id": "dojo_token","label": "DefectDojo API token set",                    "ok": bool(os.getenv("DOJO_API_TOKEN"))},
    ]
    return jsonify(checks)


@app.route("/preflight/github")
def preflight_github():
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GITHUB_PERSONAL_ACCESS_TOKEN")
    checks = [
        {"id": "prowler",    "label": "Prowler installed",              "ok": os.path.exists(PROWLER)},
        {"id": "gh_token",   "label": "GitHub token set",               "ok": bool(token)},
        {"id": "scan_file",  "label": "Prowler GitHub scan output exists", "ok": os.path.exists(GITHUB_SCAN_FILE)},
        {"id": "dojo_token", "label": "DefectDojo API token set",       "ok": bool(os.getenv("DOJO_API_TOKEN"))},
    ]
    return jsonify(checks)


@app.route("/preflight/cartography")
def preflight_cartography():
    has_key = bool(os.getenv("AWS_ACCESS_KEY_ID")) and bool(os.getenv("AWS_SECRET_ACCESS_KEY"))
    checks = [
        {"id": "cartography", "label": "Cartography installed",                         "ok": os.path.exists(CARTOGRAPHY)},
        {"id": "aws_auth",    "label": "AWS credentials set (Access Key ID + Secret)",  "ok": has_key},
        {"id": "aws_region",  "label": f"AWS region set ({os.getenv('AWS_DEFAULT_REGION', '—')})", "ok": bool(os.getenv("AWS_DEFAULT_REGION"))},
        {"id": "neo4j",       "label": "Neo4j password set",                            "ok": bool(os.getenv("NEO4J_PASSWORD"))},
    ]
    return jsonify(checks)


# ── Subprocess runner ─────────────────────────────────────────────────────────

def _stream_process(run_id: str, cmd: list, env: "dict | None" = None):
    if env is None:
        env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    with runs_lock:
        runs[run_id]["status"] = "running"
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, env=env, cwd=ENGINE_DIR,
        )
        with runs_lock:
            runs[run_id]["process"] = proc
        for line in proc.stdout:
            with runs_lock:
                runs[run_id]["lines"].append(line.rstrip("\n"))
        proc.wait()
        with runs_lock:
            runs[run_id]["status"] = "done" if proc.returncode == 0 else "error"
            runs[run_id]["returncode"] = proc.returncode
    except Exception as e:
        with runs_lock:
            runs[run_id]["lines"].append(f"RUNNER ERROR: {e}")
            runs[run_id]["status"] = "error"


def _start(cmd: list, env: "dict | None" = None) -> str:
    run_id = str(uuid.uuid4())[:8]
    with runs_lock:
        runs[run_id] = {"status": "starting", "lines": deque(maxlen=2000), "process": None, "returncode": None}
    threading.Thread(target=_stream_process, args=(run_id, cmd, env), daemon=True).start()
    return run_id


# ── Prowler scan endpoints ────────────────────────────────────────────────────

@app.route("/scan/aws", methods=["POST"])
def scan_aws():
    access_key = os.getenv("AWS_ACCESS_KEY_ID")
    secret_key = os.getenv("AWS_SECRET_ACCESS_KEY")
    region     = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    if not (access_key and secret_key):
        return jsonify({"error": "AWS credentials not set. Add Access Key ID and Secret in Account Setup."}), 400
    os.makedirs(PROWLER_OUT, exist_ok=True)
    if os.path.exists(AWS_SCAN_FILE):
        os.remove(AWS_SCAN_FILE)
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    cmd = [
        PROWLER, "aws",
        "--region", region,
        "--output-formats", "json-ocsf",
        "--output-filename", "prowler_full",
        "--output-directory", PROWLER_OUT,
        "-s", "ec2", "s3", "iam",
    ]
    run_id = _start(cmd, env)
    return jsonify({"run_id": run_id})


@app.route("/scan/github", methods=["POST"])
def scan_github():
    token = os.getenv("GITHUB_TOKEN") or os.getenv("GITHUB_PERSONAL_ACCESS_TOKEN")
    if not token:
        return jsonify({"error": "GITHUB_TOKEN not set in runner environment."}), 400

    data = request.get_json(silent=True) or {}
    repo = data.get("repo", "").strip()  # optional "owner/repo" to scope the scan

    os.makedirs(PROWLER_OUT, exist_ok=True)
    # Remove old file so Prowler writes a fresh one (prevents concatenation)
    if os.path.exists(GITHUB_SCAN_FILE):
        os.remove(GITHUB_SCAN_FILE)

    env_with_token = {**os.environ, "GITHUB_PERSONAL_ACCESS_TOKEN": token, "PYTHONUNBUFFERED": "1"}

    cmd = [
        PROWLER, "github",
        "--output-formats", "json-ocsf",
        "--output-filename", "prowler_github",
        "--output-directory", PROWLER_OUT,
        "-s", "repository", "organization",
    ]
    if repo:
        cmd += ["--repository", repo]

    return jsonify({"run_id": _start(cmd, env_with_token)})


# ── Pipeline endpoints ────────────────────────────────────────────────────────

@app.route("/run/aws", methods=["POST"])
def run_aws():
    if not os.path.exists(AWS_SCAN_FILE):
        return jsonify({"error": f"Prowler AWS scan not found. Run the Prowler scan first."}), 400
    return jsonify({"run_id": _start([PYTHON, "poc_pipeline.py"])})


@app.route("/run/github", methods=["POST"])
def run_github():
    if not os.path.exists(GITHUB_SCAN_FILE):
        return jsonify({"error": "Prowler GitHub scan not found. Run the Prowler scan first."}), 400
    data = request.get_json(silent=True) or {}
    repo = data.get("repo", "").strip()
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    if repo:
        env["GITHUB_REPO"] = repo
    return jsonify({"run_id": _start([PYTHON, "github_pipeline.py"], env)})


@app.route("/run/cartography", methods=["POST"])
def run_cartography():
    access_key = os.getenv("AWS_ACCESS_KEY_ID")
    secret_key = os.getenv("AWS_SECRET_ACCESS_KEY")
    region     = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    neo4j_uri  = os.getenv("NEO4J_URI",  "bolt://localhost:7687")
    neo4j_user = os.getenv("NEO4J_USER", "neo4j")
    if not (access_key and secret_key):
        return jsonify({"error": "AWS credentials not set. Add Access Key ID and Secret in Account Setup."}), 400
    if not os.path.exists(CARTOGRAPHY):
        return jsonify({"error": "Cartography not installed in riskenv."}), 400
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    cmd = [
        CARTOGRAPHY,
        "--neo4j-uri",              neo4j_uri,
        "--neo4j-user",             neo4j_user,
        "--neo4j-password-env-var", "NEO4J_PASSWORD",
        "--neo4j-database",         "neo4j",
        "--aws-best-effort-mode",
        "--aws-regions",            region,
        "--aws-requested-syncs",
        "s3,ec2:instance,ec2:security_group,rds,lambda_function",
    ]
    return jsonify({"run_id": _start(cmd, env)})


# ── SSE stream ────────────────────────────────────────────────────────────────

@app.route("/stream/<run_id>")
def stream(run_id: str):
    if run_id not in runs:
        return jsonify({"error": "unknown run_id"}), 404

    def generate():
        sent = 0
        while True:
            with runs_lock:
                lines  = list(runs[run_id]["lines"])
                status = runs[run_id]["status"]
            while sent < len(lines):
                yield f"data: {lines[sent]}\n\n"
                sent += 1
            if status in ("done", "error") and sent >= len(lines):
                yield f"data: __STATUS__{status}__\n\n"
                break
            time.sleep(0.3)

    return Response(stream_with_context(generate()),
                    mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/status/<run_id>")
def status(run_id: str):
    if run_id not in runs:
        return jsonify({"error": "unknown run_id"}), 404
    with runs_lock:
        r = runs[run_id]
        return jsonify({"status": r["status"], "returncode": r["returncode"]})


# ── Config management ─────────────────────────────────────────────────────────

ALLOWED_CONFIG_KEYS = {
    "AWS_ACCOUNT_ID", "AWS_DEFAULT_REGION",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
    "DOJO_API_TOKEN", "GITHUB_TOKEN",
}


def _read_env_file() -> list:
    if os.path.exists(ENV_FILE):
        with open(ENV_FILE) as f:
            return f.readlines()
    return []


def _update_env_file(updates: dict):
    """Read existing .env, update specified keys, append any new keys."""
    lines = _read_env_file()
    updated_keys: set = set()
    new_lines = []
    for line in lines:
        stripped = line.strip()
        # Keep comments and blank lines as-is
        if not stripped or stripped.startswith("#"):
            new_lines.append(line)
            continue
        if "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in updates:
                new_lines.append(f"{key}={updates[key]}\n")
                updated_keys.add(key)
                continue
        new_lines.append(line)
    # Append keys not already present
    for key, value in updates.items():
        if key not in updated_keys:
            new_lines.append(f"{key}={value}\n")
    with open(ENV_FILE, "w") as f:
        f.writelines(new_lines)


@app.route("/config/get")
def config_get():
    token_set    = bool(os.getenv("DOJO_API_TOKEN"))
    gh_token_set = bool(os.getenv("GITHUB_TOKEN") or os.getenv("GITHUB_PERSONAL_ACCESS_TOKEN"))
    access_key   = os.getenv("AWS_ACCESS_KEY_ID", "")
    return jsonify({
        "AWS_ACCOUNT_ID":        os.getenv("AWS_ACCOUNT_ID", ""),
        "AWS_DEFAULT_REGION":    os.getenv("AWS_DEFAULT_REGION", ""),
        "AWS_ACCESS_KEY_ID":     access_key,
        "AWS_ACCESS_KEY_SET":    bool(access_key),
        "AWS_SECRET_KEY_SET":    bool(os.getenv("AWS_SECRET_ACCESS_KEY")),
        "AWS_SESSION_TOKEN_SET": bool(os.getenv("AWS_SESSION_TOKEN")),
        "DOJO_API_TOKEN_SET":    token_set,
        "GITHUB_TOKEN_SET":      gh_token_set,
    })


@app.route("/config/save", methods=["POST"])
def config_save():
    data = request.get_json(silent=True) or {}
    # Only update non-empty values that are not the placeholder mask
    updates = {
        k: v for k, v in data.items()
        if k in ALLOWED_CONFIG_KEYS and v and v != "***"
    }
    if not updates:
        return jsonify({"error": "No valid fields to update."}), 400
    # Update live environment for current process
    for key, value in updates.items():
        os.environ[key] = value
    # Persist to .env file for next restart
    try:
        _update_env_file(updates)
    except Exception as e:
        return jsonify({"error": f"Could not write .env file: {e}"}), 500
    return jsonify({"saved": list(updates.keys())})


if __name__ == "__main__":
    print("Pipeline Runner listening on http://0.0.0.0:9999")
    app.run(host="0.0.0.0", port=9999, debug=False, threaded=True)
