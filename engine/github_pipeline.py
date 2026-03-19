"""
GitHub pipeline — parses Prowler GitHub OCSF output, seeds DefectDojo,
bridges to Neo4j, enriches, and scores contextual risk.

Run from engine/ directory:
  cd engine && ../riskenv/bin/python github_pipeline.py

Expects Prowler output at: /tmp/prowler_out/prowler_github.ocsf.json

To generate it:
  GITHUB_PERSONAL_ACCESS_TOKEN=<token> prowler github \\
    --repository SafalKarkey/Synapse \\
    --output-formats json-ocsf \\
    --output-filename prowler_github \\
    --output-directory /tmp/prowler_out \\
    -s repository organization
"""

import sys
import os
from neo4j import GraphDatabase

sys.path.insert(0, os.path.dirname(__file__))
from config import NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD
from import_github import parse_github_findings, seed_github_findings

PROWLER_JSON = "/tmp/prowler_out/prowler_github.ocsf.json"


def clear_github_vulns(repo_filter: str = ""):
    print("\n[0/6] Clearing stale GitHub vulnerability nodes...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as s:
        if repo_filter:
            result = s.run("""
                MATCH (a:GitHubRepository {fullname: $repo})-[:HAS_VULNERABILITY]->(v:Vulnerability)
                DETACH DELETE v
                RETURN count(v) AS deleted
            """, repo=repo_filter)
        else:
            result = s.run("""
                MATCH (a:GitHubRepository)-[:HAS_VULNERABILITY]->(v:Vulnerability)
                DETACH DELETE v
                RETURN count(v) AS deleted
            """)
        deleted = result.single()["deleted"]
    driver.close()
    print(f"  Cleared {deleted} stale nodes")


def seed_cartography_repos(repo_filter: str = ""):
    """
    Ensure GitHubRepository nodes exist in Neo4j for repos in the scan.
    Cartography is the preferred source — this is a fallback seed so the
    pipeline works even if Cartography hasn't run yet.
    If repo_filter is set (e.g. "owner/repo"), only that repo is seeded.
    """
    print("\n[1/6] Ensuring GitHubRepository nodes exist in Neo4j...")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))

    import json
    decoder = json.JSONDecoder()
    with open(PROWLER_JSON) as f:
        content = f.read().strip()
    raw = []
    idx = 0
    while idx < len(content):
        while idx < len(content) and content[idx] in ' \t\n\r':
            idx += 1
        if idx >= len(content):
            break
        obj, end = decoder.raw_decode(content, idx)
        raw.extend(obj) if isinstance(obj, list) else raw.append(obj)
        idx = end

    repos = {}
    for item in raw:
        resource = (item.get("resources") or [{}])[0]
        meta = resource.get("data", {}).get("metadata", {})
        full_name = meta.get("full_name", "")
        if full_name and full_name not in repos:
            if repo_filter and full_name != repo_filter:
                continue
            repos[full_name] = {
                "full_name": full_name,
                "name":      meta.get("name", full_name.split("/")[-1]),
                "owner":     meta.get("owner", full_name.split("/")[0]),
                "private":   meta.get("private", True),
                "archived":  meta.get("archived", False),
            }

    with driver.session() as s:
        for repo in repos.values():
            s.run("""
                MERGE (r:GitHubRepository {fullname: $full_name})
                SET r.name     = $name,
                    r.owner    = $owner,
                    r.id       = $full_name,
                    r.private  = $private,
                    r.archived = $archived
            """, **repo)
            # Ensure org node + ownership edge
            s.run("""
                MERGE (o:GitHubOrganization {login: $owner})
                SET o.id = $owner
                WITH o
                MATCH (r:GitHubRepository {fullname: $full_name})
                MERGE (o)-[:OWNER]->(r)
            """, owner=repo["owner"], full_name=repo["full_name"])

    driver.close()
    print(f"  Ensured {len(repos)} GitHubRepository node(s)")


def run_bridge():
    print("\n[3/6] Bridging DefectDojo → Neo4j...")
    from bridge import Bridge
    b = Bridge(); b.sync(); b.close()


def run_enrichment():
    print("\n[4/6] Enriching with CISA KEV + EPSS...")
    from enrichers import Enricher
    e = Enricher(); e.run_all(); e.close()


def run_scoring():
    print("\n[5/6] Calculating contextual risk scores...")
    from risk_engine import RiskEngine
    r = RiskEngine(); r.run_all(); r.close()


def print_results():
    print("\n[6/6] Results:")
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as s:
        rows = s.run("""
            MATCH (a:GitHubRepository)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
            WHERE r.contextual_risk_score IS NOT NULL
            RETURN a.fullname AS repo,
                   v.title    AS finding,
                   v.severity AS severity,
                   r.contextual_risk_score AS score,
                   r.risk_exposure         AS exposure,
                   r.risk_blast_radius     AS blast
            ORDER BY r.contextual_risk_score DESC
        """)
        results = [dict(r) for r in rows]
    driver.close()

    if not results:
        print("  No scored vulnerabilities found. Check bridge matching.")
        return

    print(f"\n  {'REPO':<35} {'SEVERITY':<10} {'SCORE':>6}  {'EXP':>4}  {'BLAST':>5}")
    print("  " + "─" * 70)
    for r in results:
        print(f"  {str(r['repo']):<35} {str(r['severity']):<10} "
              f"{r['score']:>6.1f}  {r['exposure']:>4.0f}  {r['blast']:>5.0f}")
    print(f"\n  Total scored findings: {len(results)}")


if __name__ == "__main__":
    print("=" * 60)
    print("RISK PLATFORM — GITHUB PIPELINE")
    print("=" * 60)

    repo_filter = os.getenv("GITHUB_REPO", "").strip()
    if repo_filter:
        print(f"  Scoping pipeline to repository: {repo_filter}")

    if not os.path.exists(PROWLER_JSON):
        print(f"ERROR: Prowler GitHub output not found at {PROWLER_JSON}")
        print("Run: GITHUB_PERSONAL_ACCESS_TOKEN=<token> prowler github \\")
        print("       --repository SafalKarkey/Synapse \\")
        print("       --output-formats json-ocsf --output-filename prowler_github \\")
        print("       --output-directory /tmp/prowler_out -s repository organization")
        sys.exit(1)

    clear_github_vulns(repo_filter)
    seed_cartography_repos(repo_filter)

    print("\n[2/6] Seeding findings into DefectDojo...")
    findings = parse_github_findings(PROWLER_JSON)
    if repo_filter:
        findings = [f for f in findings if f["full_name"] == repo_filter]
    if not findings:
        print("ERROR: No FAIL findings found.")
        sys.exit(1)
    seed_github_findings(findings)

    run_bridge()
    run_enrichment()
    run_scoring()
    print_results()

    print("\n" + "=" * 60)
    print("DONE — open http://localhost:8888 and select GitHub")
    print("=" * 60)
