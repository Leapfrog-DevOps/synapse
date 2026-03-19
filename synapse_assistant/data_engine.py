"""
data_engine.py — Fetches internal security data from Neo4j.
This is the SINGLE SOURCE OF TRUTH for all factual assertions.
The LLM must NEVER invent values that can be retrieved from here.
"""

import os
from neo4j import GraphDatabase

NEO4J_URI  = os.getenv("NEO4J_URI",  "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASS = os.getenv("NEO4J_PASS", "changeme123")

ALL_ASSET_LABELS = [
    "S3Bucket", "EC2Instance", "RDSInstance", "LambdaFunction", "AWSRole",
    "GitHubRepository", "GitHubOrganization",
    "AzureStorageAccount", "AzureVirtualMachine", "AzureSubscription",
    "GCPBucket", "GCPInstance", "GCPProject",
]
def _get_where(provider: str | None = None) -> str:
    labels = ALL_ASSET_LABELS
    if provider == 'AWS':
        labels = [l for l in labels if l in ['S3Bucket', 'EC2Instance', 'RDSInstance', 'LambdaFunction', 'AWSRole']]
    elif provider == 'Azure':
        labels = [l for l in labels if l in ['AzureStorageAccount', 'AzureVirtualMachine', 'AzureSubscription']]
    elif provider == 'GCP':
        labels = [l for l in labels if l in ['GCPBucket', 'GCPInstance', 'GCPProject']]
    elif provider == 'GitHub':
        labels = [l for l in labels if l in ['GitHubRepository', 'GitHubOrganization']]
    return "(" + " OR ".join(f"a:{l}" for l in labels) + ")"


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


def _run(cypher: str, **params) -> list:
    driver = None
    try:
        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASS))
        with driver.session() as s:
            return [_sanitize(dict(r)) for r in s.run(cypher, **params)]
    except Exception as e:
        return [{"_error": str(e)}]
    finally:
        if driver:
            try:
                driver.close()
            except Exception:
                pass


def _is_error(rows: list) -> bool:
    return len(rows) == 1 and "_error" in rows[0]


# ─────────────────────────────────────────────────────────────────────────────

def get_summary(provider: str | None = None) -> dict:
    """Platform-wide high-level summary."""
    rows = _run(f"""
        MATCH (a) WHERE {_get_where(provider)}
        OPTIONAL MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WITH count(DISTINCT a) AS total_assets,
             count(DISTINCT v) AS total_vulns,
             avg(r.contextual_risk_score) AS avg_score,
             max(r.contextual_risk_score) AS max_score
        RETURN total_assets, total_vulns,
               round(coalesce(avg_score,0)*10)/10.0 AS avg_score,
               coalesce(max_score,0) AS max_score
    """)
    return rows[0] if (rows and not _is_error(rows)) else {}


def get_provider_summary(provider: str | None = None) -> list:
    """Breakdown of assets and vulnerabilities by cloud provider / source."""
    rows = _run(f"""
        MATCH (a) WHERE {_get_where(provider)}
        WITH a,
             CASE
                 WHEN labels(a)[0] IN ['S3Bucket', 'EC2Instance', 'RDSInstance', 'LambdaFunction', 'AWSRole'] THEN 'AWS'
                 WHEN labels(a)[0] IN ['AzureStorageAccount', 'AzureVirtualMachine', 'AzureSubscription'] THEN 'Azure'
                 WHEN labels(a)[0] IN ['GCPBucket', 'GCPInstance', 'GCPProject'] THEN 'GCP'
                 WHEN labels(a)[0] IN ['GitHubRepository', 'GitHubOrganization'] THEN 'GitHub'
                 ELSE 'Unknown'
             END AS provider
        OPTIONAL MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        RETURN provider,
               count(DISTINCT a) AS asset_count,
               count(DISTINCT v) AS vuln_count
        ORDER BY asset_count DESC
    """)
    return rows if not _is_error(rows) else []


def get_assets(limit: int = 50, provider: str | None = None) -> list:
    """All known assets with key context properties."""
    rows = _run(f"""
        MATCH (a) WHERE {_get_where(provider)}
        OPTIONAL MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WITH a, count(DISTINCT v) AS vuln_count,
             max(r.contextual_risk_score) AS top_score,
             CASE
                 WHEN labels(a)[0] IN ['S3Bucket', 'EC2Instance', 'RDSInstance', 'LambdaFunction', 'AWSRole'] THEN 'AWS'
                 WHEN labels(a)[0] IN ['AzureStorageAccount', 'AzureVirtualMachine', 'AzureSubscription'] THEN 'Azure'
                 WHEN labels(a)[0] IN ['GCPBucket', 'GCPInstance', 'GCPProject'] THEN 'GCP'
                 WHEN labels(a)[0] IN ['GitHubRepository', 'GitHubOrganization'] THEN 'GitHub'
                 ELSE 'Unknown'
             END AS provider
        RETURN a.id                                          AS asset_id,
               coalesce(a.name, a.id)                       AS asset_name,
               labels(a)[0]                                 AS asset_type,
               provider                                     AS provider,
               coalesce(a.exposed, a.public_access, false)  AS is_exposed,
               coalesce(a.environment, 'unknown')           AS environment,
               coalesce(a.owner, a.created_by, 'unowned')   AS owner,
               vuln_count,
               coalesce(top_score, 0) AS top_score
        ORDER BY top_score DESC, vuln_count DESC
        LIMIT $limit
    """, limit=limit)
    return rows if not _is_error(rows) else []


def get_top_risks(limit: int = 20, provider: str | None = None) -> list:
    """Top risk findings ordered by contextual risk score."""
    rows = _run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_get_where(provider)} AND r.contextual_risk_score IS NOT NULL
        WITH a, r, v,
             CASE
                 WHEN labels(a)[0] IN ['S3Bucket', 'EC2Instance', 'RDSInstance', 'LambdaFunction', 'AWSRole'] THEN 'AWS'
                 WHEN labels(a)[0] IN ['AzureStorageAccount', 'AzureVirtualMachine', 'AzureSubscription'] THEN 'Azure'
                 WHEN labels(a)[0] IN ['GCPBucket', 'GCPInstance', 'GCPProject'] THEN 'GCP'
                 WHEN labels(a)[0] IN ['GitHubRepository', 'GitHubOrganization'] THEN 'GitHub'
                 ELSE 'Unknown'
             END AS provider
        RETURN a.id                            AS asset_id,
               labels(a)[0]                   AS asset_type,
               provider                        AS provider,
               v.title                         AS finding,
               v.severity                      AS severity,
               v.cve_id                        AS cve_id,
               coalesce(v.in_cisa_kev, false)  AS in_kev,
               coalesce(v.epss_score, 0.0)     AS epss_score,
               r.contextual_risk_score         AS score,
               r.risk_base                     AS base_score,
               r.risk_exposure                 AS exposure_factor,
               r.risk_exploitability           AS exploitability_factor,
               r.risk_confidence               AS confidence
        ORDER BY r.contextual_risk_score DESC
        LIMIT $limit
    """, limit=limit)
    return rows if not _is_error(rows) else []


def get_vulnerabilities(limit: int = 30, provider: str | None = None) -> list:
    """Unique vulnerabilities with aggregated stats."""
    rows = _run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_get_where(provider)}
        WITH v, a, r,
             CASE
                 WHEN labels(a)[0] IN ['S3Bucket', 'EC2Instance', 'RDSInstance', 'LambdaFunction', 'AWSRole'] THEN 'AWS'
                 WHEN labels(a)[0] IN ['AzureStorageAccount', 'AzureVirtualMachine', 'AzureSubscription'] THEN 'Azure'
                 WHEN labels(a)[0] IN ['GCPBucket', 'GCPInstance', 'GCPProject'] THEN 'GCP'
                 WHEN labels(a)[0] IN ['GitHubRepository', 'GitHubOrganization'] THEN 'GitHub'
                 ELSE 'Unknown'
             END AS provider
        RETURN v.title                         AS title,
               v.severity                      AS severity,
               v.cve_id                        AS cve_id,
               coalesce(v.in_cisa_kev, false)  AS in_kev,
               coalesce(v.epss_score, 0.0)     AS epss_score,
               count(DISTINCT a)               AS affected_assets,
               collect(DISTINCT provider)      AS affected_providers,
               max(r.contextual_risk_score)    AS max_score
        ORDER BY max_score DESC
        LIMIT $limit
    """, limit=limit)
    return rows if not _is_error(rows) else []


def get_critical_assets(limit: int = 10, provider: str | None = None) -> list:
    """Assets with the highest risk scores — most critical."""
    rows = _run(f"""
        MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
        WHERE {_get_where(provider)} AND r.contextual_risk_score >= 7.0
        WITH a, max(r.contextual_risk_score) AS top_score,
             count(DISTINCT v) AS vuln_count
        RETURN a.id                     AS asset_id,
               labels(a)[0]            AS asset_type,
               coalesce(a.name, a.id)  AS asset_name,
               top_score, vuln_count
        ORDER BY top_score DESC
        LIMIT $limit
    """, limit=limit)
    return rows if not _is_error(rows) else []


def extract_provider(query: str) -> str | None:
    q = query.lower()
    if 'aws' in q or 'amazon' in q: return 'AWS'
    if 'azure' in q: return 'Azure'
    if 'gcp' in q or 'google' in q: return 'GCP'
    if 'github' in q: return 'GitHub'
    return None

def build_context(query: str) -> str:
    """
    Assembles a condensed, structured context block from all relevant internal data.
    This string is injected INTO the LLM system prompt.
    The LLM must answer ONLY from this context for factual claims.
    """
    prov = extract_provider(query)
    summary  = get_summary(provider=prov)
    providers = get_provider_summary(provider=prov)
    assets   = get_assets(limit=25, provider=prov)
    risks    = get_top_risks(limit=15, provider=prov)
    vulns    = get_vulnerabilities(limit=15, provider=prov)

    sections = []
    if prov:
        sections.append(f"\\n🚨 [FILTER ACTIVE] This data strictly represents only: {prov} 🚨")

    # --- Platform Summary ---
    if summary:
        sections.append(
            "[PLATFORM SUMMARY]\n"
            f"Total Assets: {summary.get('total_assets', 'N/A')}\n"
            f"Total Vulnerabilities: {summary.get('total_vulns', 'N/A')}\n"
            f"Average Risk Score: {summary.get('avg_score', 'N/A')}\n"
            f"Maximum Risk Score: {summary.get('max_score', 'N/A')}"
        )

    # --- Sources / Providers Summary ---
    if providers:
        lines = []
        for p in providers:
            # Drop the 'Unknown' provider if its counts are 0, else keep it
            lines.append(f"  Source: {p.get('provider', '?')} | Assets: {p.get('asset_count', 0)} | Vulnerabilities: {p.get('vuln_count', 0)}")
        sections.append(f"[SOURCES / PROVIDERS SUMMARY] (Total unique sources: {len(providers)})\n" + "\n".join(lines))

    # --- Assets ---
    if assets:
        lines = []
        for a in assets[:20]:
            lines.append(
                f"  [{a.get('provider', '?')} | {a.get('asset_type','?')}] {a.get('asset_name', a.get('asset_id','?'))} | "
                f"vulns={a.get('vuln_count',0)} | top_risk={float(a.get('top_score',0)):.1f} | "
                f"exposed={a.get('is_exposed','unknown')} | env={a.get('environment','?')} | "
                f"owner={a.get('owner','?')}"
            )
        sections.append("[ASSETS]\n" + "\n".join(lines))

    # --- Top Risk Findings ---
    if risks:
        lines = []
        for r in risks:
            kev = " [CISA-KEV]" if r.get("in_kev") else ""
            lines.append(
                f"  [{r.get('provider', '?')}] {r.get('asset_id','?')} ({r.get('asset_type','?')}) ← "
                f"{r.get('finding','?')} [{r.get('severity','?')}]{kev} | "
                f"score={float(r.get('score',0)):.1f} | cve={r.get('cve_id','N/A')} | "
                f"epss={float(r.get('epss_score',0)):.3f} | conf={r.get('confidence','?')}"
            )
        sections.append("[TOP RISK FINDINGS]\n" + "\n".join(lines))

    # --- Vulnerabilities ---
    if vulns:
        lines = []
        for v in vulns:
            kev = " [CISA-KEV]" if v.get("in_kev") else ""
            provs = ",".join(v.get('affected_providers', [])) or "?"
            lines.append(
                f"  {v.get('title','?')} [{v.get('severity','?')}]{kev} | "
                f"providers: [{provs}] | "
                f"affected={v.get('affected_assets',0)} | "
                f"cve={v.get('cve_id','N/A')} | epss={float(v.get('epss_score',0)):.3f}"
            )
        sections.append("[VULNERABILITIES]\n" + "\n".join(lines))

    if not sections:
        return "No data available in the current dataset."

    return "\n\n".join(sections)
