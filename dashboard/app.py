"""
Risk Platform — Custom Dashboard API
Serves Neo4j data to the single-page frontend.

All data endpoints accept ?service=<key> to scope results to a specific
Cartography source. Adding a new source = one entry in SERVICE_REGISTRY.
"""

from flask import Flask, jsonify, request, send_from_directory, Response, stream_with_context
from flask_cors import CORS
from neo4j import GraphDatabase
import os
import sys
import requests as http

app = Flask(__name__, static_folder="static")
CORS(app)

# ── Synapse Assistant (optional AI feature ─ no existing routes modified) ─────────
try:
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from synapse_assistant.api import synapse_bp
    app.register_blueprint(synapse_bp)
except Exception as _sa_err:
    print(f"[Synapse Assistant] Module not loaded: {_sa_err}")

NEO4J_URI  = os.getenv("NEO4J_URI",  "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASS = os.getenv("NEO4J_PASS", "changeme123")

# ── Service registry ──────────────────────────────────────────────────────────
# To add a new Cartography source: add one entry here. Nothing else changes.
SERVICE_REGISTRY = {
    "aws": {
        "label": "AWS",
        "icon": "☁️",
        "neo4j_labels": ["S3Bucket", "EC2Instance", "RDSInstance", "LambdaFunction", "AWSRole"],
    },
    "github": {
        "label": "GitHub",
        "icon": "🐙",
        "neo4j_labels": ["GitHubRepository", "GitHubOrganization"],
    },
    "azure": {
        "label": "Azure",
        "icon": "🔷",
        "neo4j_labels": ["AzureStorageAccount", "AzureVirtualMachine", "AzureSubscription"],
    },
    "gcp": {
        "label": "GCP",
        "icon": "🌐",
        "neo4j_labels": ["GCPBucket", "GCPInstance", "GCPProject"],
    },
}

ALL_ASSET_LABELS = [lbl for svc in SERVICE_REGISTRY.values() for lbl in svc["neo4j_labels"]]


def _labels_for(service: str) -> list:
    if service and service != "all" and service in SERVICE_REGISTRY:
        return SERVICE_REGISTRY[service]["neo4j_labels"]
    return ALL_ASSET_LABELS


def _where(labels: list, var: str = "a") -> str:
    """Build a Cypher WHERE clause fragment: (a:S3Bucket OR a:EC2Instance ...)"""
    return "(" + " OR ".join(f"{var}:{lbl}" for lbl in labels) + ")"


driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))


def _sanitize(obj):
    if hasattr(obj, "items"):
        return {k: _sanitize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize(v) for v in obj]
    if hasattr(obj, "iso_format"):
        return obj.iso_format()
    if isinstance(obj, (int, float, str, bool)) or obj is None:
        return obj
    return str(obj)


def run(cypher, **params):
    with driver.session() as s:
        return [_sanitize(dict(r)) for r in s.run(cypher, **params)]


# ── Static ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory("static", "index.html")


# ── API: Service list ─────────────────────────────────────────────────────────

@app.route("/api/services")
def services():
    """
    Returns all registered services with live asset + vuln counts from Neo4j.
    The frontend uses this to build the service selector — no hardcoding needed.
    """
    result = []
    for key, meta in SERVICE_REGISTRY.items():
        labels = meta["neo4j_labels"]
        where  = _where(labels, "a")
        rows = run(f"""
            MATCH (a) WHERE {where}
            OPTIONAL MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
            RETURN labels(a)[0] AS lbl, count(DISTINCT a) AS assets,
                   count(DISTINCT v) AS vulns
        """)
        total_assets = sum(r["assets"] for r in rows)
        total_vulns  = sum(r["vulns"]  for r in rows)
        breakdown    = {r["lbl"]: r["assets"] for r in rows if r["lbl"]}
        result.append({
            "key":       key,
            "label":     meta["label"],
            "icon":      meta["icon"],
            "assets":    total_assets,
            "vulns":     total_vulns,
            "breakdown": breakdown,
            "available": total_assets > 0,
        })
    return jsonify(result)


# ── API: Summary ──────────────────────────────────────────────────────────────

@app.route("/api/reset", methods=["POST"])
def reset_database():
    try:
        with GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS)) as driver:
            with driver.session(database="neo4j") as session:
                result = session.run("MATCH (n) DETACH DELETE n RETURN count(n) AS deleted")
                deleted = result.single()["deleted"]
        return jsonify({"deleted": deleted})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/summary")
def summary():
    service = request.args.get("service", "all")
    labels  = _labels_for(service)
    where   = _where(labels, "n")

    asset_counts = run(f"""
        MATCH (n) WHERE {where}
        RETURN labels(n)[0] AS label, count(n) AS cnt
        ORDER BY cnt DESC
    """)
    total_assets    = sum(r["cnt"] for r in asset_counts)
    asset_breakdown = {r["label"]: r["cnt"] for r in asset_counts}

    score_row = run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_where(labels, 'a')} AND r.contextual_risk_score IS NOT NULL
        WITH count(DISTINCT v) AS total_vulns,
             avg(r.contextual_risk_score) AS avg_score,
             max(r.contextual_risk_score) AS max_score
        RETURN total_vulns,
               round(avg_score * 10) / 10.0 AS avg_score,
               max_score
    """)
    row = score_row[0] if score_row else {"total_vulns": 0, "avg_score": 0, "max_score": 0}

    scanned = run(f"""
        MATCH (a) WHERE {_where(labels, 'a')}
        AND exists((a)-[:HAS_VULNERABILITY]->())
        RETURN count(a) AS scanned
    """)
    scanned_count = scanned[0]["scanned"] if scanned else 0
    coverage_pct  = round(scanned_count / total_assets * 100, 1) if total_assets > 0 else 0

    row["total_assets"]    = total_assets
    row["covered_assets"]  = scanned_count
    row["blind_spots"]     = total_assets - scanned_count
    row["coverage_pct"]    = coverage_pct
    row["asset_breakdown"] = asset_breakdown
    row["service"]         = service

    # IAM is AWS-specific — only include when viewing AWS or all
    if service in ("all", "aws"):
        iam = run("""
            MATCH (r:AWSRole) WITH count(r) AS roles
            OPTIONAL MATCH (p:AWSPrincipal) WITH roles, count(p) AS principals
            RETURN roles, principals
        """)
        if iam:
            row["iam_roles"]      = iam[0]["roles"]
            row["iam_principals"] = iam[0]["principals"]

    pm = run("MATCH (p:PipelineMetadata) RETURN p.match_rate AS match_rate, p.matched AS matched LIMIT 1")
    if pm:
        row["match_rate"] = pm[0]["match_rate"]
        row["matched"]    = pm[0]["matched"]

    return jsonify(row)


# ── API: Top risks ────────────────────────────────────────────────────────────

@app.route("/api/risks")
def risks():
    service = request.args.get("service", "all")
    repo_filter = request.args.get("repo", "")
    labels  = _labels_for(service)
    repo_where = ""
    repo_params: "dict[str, str]" = {}
    if repo_filter and service == "github":
        repo_where = " AND a.fullname = $repo_filter"
        repo_params = {"repo_filter": repo_filter}
    rows = run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_where(labels, 'a')} AND r.contextual_risk_score IS NOT NULL{repo_where}
        RETURN a.id                             AS asset,
               labels(a)[0]                    AS asset_type,
               v.title                          AS finding,
               v.severity                       AS severity,
               r.contextual_risk_score          AS score,
               r.risk_base                      AS base,
               r.risk_exposure                  AS exposure,
               r.risk_blast_radius              AS blast_radius,
               r.risk_exploitability            AS exploitability,
               r.risk_sensitivity               AS sensitivity,
               r.risk_confidence                AS confidence,
               coalesce(v.in_cisa_kev, false)   AS in_kev,
               coalesce(v.epss_score, 0.0)      AS epss_score,
               v.cve_id                         AS cve_id
        ORDER BY r.contextual_risk_score DESC
    """, **repo_params)
    return jsonify(rows)


# ── API: Attack graph ─────────────────────────────────────────────────────────

@app.route("/api/graph")
def graph():
    service = request.args.get("service", "all")
    repo_filter = request.args.get("repo", "")
    labels  = _labels_for(service)
    nodes   = {}
    edges   = []

    # Build optional repo filter clause (GitHub only)
    repo_where = ""
    repo_params: "dict[str, str]" = {}
    if repo_filter and service == "github":
        repo_where = " AND a.fullname = $repo_filter"
        repo_params = {"repo_filter": repo_filter}

    # Layer 1: Asset → Vulnerability
    rows = run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_where(labels, 'a')} AND r.contextual_risk_score IS NOT NULL{repo_where}
        OPTIONAL MATCH (acc)-[:RESOURCE]->(a)
        WHERE acc:AWSAccount OR acc:AzureSubscription OR acc:GCPProject
        RETURN coalesce(acc.id, 'unknown-account') AS acc_id,
               coalesce(labels(acc)[0], 'CloudAccount') AS acc_type,
               a.id         AS asset_id,
               labels(a)[0] AS asset_type,
               v.title      AS vuln_title,
               v.severity   AS severity,
               r.contextual_risk_score AS score
    """, **repo_params)
    for row in rows:
        acc_id   = row["acc_id"]
        asset_id = row["asset_id"] or "unknown-asset"
        vuln_id  = f"vuln::{row['vuln_title']}"

        if acc_id not in nodes:
            nodes[acc_id] = {"id": acc_id, "label": acc_id, "type": row["acc_type"], "score": None}
        if asset_id not in nodes:
            nodes[asset_id] = {"id": asset_id, "label": asset_id.split("/")[-1], "type": row["asset_type"], "score": row["score"]}
        else:
            if (nodes[asset_id]["score"] or 0) < (row["score"] or 0):
                nodes[asset_id]["score"] = row["score"]
        if vuln_id not in nodes:
            nodes[vuln_id] = {"id": vuln_id, "label": row["vuln_title"], "type": "Vulnerability", "severity": row["severity"], "score": None}

        edges.append({"source": acc_id,   "target": asset_id, "type": "RESOURCE",          "score": None})
        edges.append({"source": asset_id, "target": vuln_id,  "type": "HAS_VULNERABILITY", "score": row["score"]})

    # Layer 2: IAM roles (AWS only)
    if service in ("all", "aws"):
        asset_where = _where(_labels_for("aws"), "a")
        rows = run(f"""
            MATCH (role:AWSRole)
            OPTIONAL MATCH (role)-[:POLICY]->(pol:AWSPolicy)
            WITH role, count(pol) AS policy_count
            ORDER BY policy_count DESC LIMIT 8
            MATCH (a)-[:HAS_VULNERABILITY]->(:Vulnerability)
            WHERE {asset_where} AND a.id IS NOT NULL
            RETURN role.arn   AS role_id,
                   role.name  AS role_name,
                   policy_count,
                   collect(DISTINCT a.id)[0..3] AS assets
        """)
        for row in rows:
            role_id = row["role_id"] or f"role::{row['role_name']}"
            if role_id not in nodes:
                nodes[role_id] = {"id": role_id, "label": row["role_name"] or role_id, "type": "AWSRole", "score": None, "allow_count": row["policy_count"]}
            for asset_id in (row["assets"] or []):
                if asset_id in nodes:
                    edges.append({"source": role_id, "target": asset_id, "type": "CAN_ACCESS", "score": None})

        # Layer 3: Trust relationships
        role_ids = [n["id"] for n in nodes.values() if n["type"] == "AWSRole"]
        if role_ids:
            trust_rows = run("""
                MATCH (role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(p:AWSPrincipal)
                WHERE role.arn IN $role_ids
                RETURN role.arn AS role_id, p.arn AS principal_arn, p.principaltype AS ptype
                LIMIT 20
            """, role_ids=role_ids)
            for row in trust_rows:
                if not row["principal_arn"]:
                    continue
                p_id = f"principal::{row['principal_arn']}"
                if p_id not in nodes:
                    nodes[p_id] = {"id": p_id, "label": row["principal_arn"].split("/")[-1], "type": row["ptype"] or "AWSPrincipal", "score": None}
                if row["role_id"] in nodes:
                    edges.append({"source": p_id, "target": row["role_id"], "type": "TRUSTS", "score": None})

    seen = set()
    unique_edges = [e for e in edges if (k := (e["source"], e["target"], e["type"])) not in seen and not seen.add(k)]
    return jsonify({"nodes": list(nodes.values()), "edges": unique_edges})


# ── API: IAM blast radius ─────────────────────────────────────────────────────

@app.route("/api/iam")
def iam():
    rows = run("""
        MATCH (role:AWSRole)
        OPTIONAL MATCH (role)-[:POLICY]->(pol:AWSPolicy)
        WITH role, count(pol) AS policy_count
        ORDER BY policy_count DESC LIMIT 15
        OPTIONAL MATCH (role)-[:TRUSTS_AWS_PRINCIPAL]->(p:AWSPrincipal)
        WITH role, policy_count, collect(DISTINCT p.principaltype)[0..3] AS trusted_types
        RETURN coalesce(role.name, role.arn, 'unknown') AS name,
               role.arn     AS role_id,
               policy_count AS allow_count,
               trusted_types
    """)
    return jsonify(rows)


# ── API: Coverage / blind spots ───────────────────────────────────────────────

@app.route("/api/coverage")
def coverage():
    service = request.args.get("service", "all")
    labels  = _labels_for(service)
    where   = _where(labels, "a")

    assets = run(f"""
        MATCH (a) WHERE {where}
        OPTIONAL MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WITH a.id              AS asset_id,
             coalesce(a.name, a.id) AS asset_name,
             labels(a)[0]      AS asset_type,
             count(v)          AS vuln_count,
             max(r.contextual_risk_score) AS top_score
        RETURN asset_id, asset_name, asset_type, vuln_count,
               coalesce(top_score, 0) AS top_score,
               CASE WHEN vuln_count > 0 THEN true ELSE false END AS has_findings
        ORDER BY top_score DESC, asset_id
    """)

    severity_counts = run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_where(labels, 'a')}
        RETURN v.severity AS severity, count(*) AS cnt
        ORDER BY cnt DESC
    """)

    total    = len(assets)
    covered  = sum(1 for a in assets if a["has_findings"])
    coverage_pct = round(covered / total * 100, 1) if total > 0 else 0

    return jsonify({
        "summary": {
            "total_assets":   total,
            "covered_assets": covered,
            "blind_spots":    total - covered,
            "coverage_pct":   coverage_pct,
        },
        "assets":             assets,
        "severity_breakdown": severity_counts,
    })


# ── API: Vulnerabilities ──────────────────────────────────────────────────────

@app.route("/api/vulns")
def vulns():
    service = request.args.get("service", "all")
    labels  = _labels_for(service)
    rows = run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_where(labels, 'a')}
        RETURN v.title                          AS title,
               v.severity                       AS severity,
               v.cve_id                         AS cve_id,
               coalesce(v.in_cisa_kev, false)   AS in_kev,
               coalesce(v.epss_score, 0.0)      AS epss_score,
               count(DISTINCT a)                AS affected_assets,
               avg(r.contextual_risk_score)     AS avg_score,
               max(r.contextual_risk_score)     AS max_score
        ORDER BY max_score DESC
    """)
    return jsonify(rows)


# ── API: Pipeline trigger + log proxy ────────────────────────────────────────

RUNNER_URL = os.getenv("RUNNER_URL", "http://localhost:9999")


@app.route("/api/pipeline/run", methods=["POST"])
def pipeline_run():
    pipeline = request.json.get("pipeline", "aws")
    repo = request.json.get("repo", "")
    payload = {"repo": repo} if repo else {}
    try:
        resp = http.post(f"{RUNNER_URL}/run/{pipeline}", json=payload, timeout=5)
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": f"Runner unreachable: {e}"}), 503


@app.route("/api/pipeline/scan", methods=["POST"])
def pipeline_scan():
    pipeline = request.json.get("pipeline", "aws")
    repo = request.json.get("repo", "")
    payload = {"repo": repo} if repo else {}
    try:
        resp = http.post(f"{RUNNER_URL}/scan/{pipeline}", json=payload, timeout=5)
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": f"Runner unreachable: {e}"}), 503


@app.route("/api/pipeline/preflight/<pipeline>")
def pipeline_preflight(pipeline):
    try:
        resp = http.get(f"{RUNNER_URL}/preflight/{pipeline}", timeout=5)
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": f"Runner unreachable: {e}"}), 503


# ── API: GitHub repository list ───────────────────────────────────────────────

@app.route("/api/github/repos")
def github_repos():
    """Returns all GitHubRepository nodes stored in Neo4j."""
    rows = run("""
        MATCH (r:GitHubRepository)
        RETURN r.fullname AS fullname, r.name AS name, r.owner AS owner
        ORDER BY r.fullname
    """)
    return jsonify(rows)


@app.route("/api/pipeline/stream/<run_id>")
def pipeline_stream(run_id):
    runner_url = f"{RUNNER_URL}/stream/{run_id}"

    def generate():
        try:
            with http.get(runner_url, stream=True, timeout=(5, None)) as r:
                for chunk in r.iter_content(chunk_size=None, decode_unicode=True):
                    if chunk:
                        yield chunk
        except Exception as e:
            yield f"data: RUNNER ERROR: {e}\n\n"

    return Response(stream_with_context(generate()),
                    mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── API: Config management ────────────────────────────────────────────────────

@app.route("/api/config/get")
def config_get():
    try:
        resp = http.get(f"{RUNNER_URL}/config/get", timeout=5)
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": f"Runner unreachable: {e}"}), 503


@app.route("/api/config/save", methods=["POST"])
def config_save():
    try:
        resp = http.post(f"{RUNNER_URL}/config/save", json=request.json, timeout=5)
        return jsonify(resp.json()), resp.status_code
    except Exception as e:
        return jsonify({"error": f"Runner unreachable: {e}"}), 503


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8888, debug=False)
