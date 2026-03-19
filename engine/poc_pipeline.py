"""
Production pipeline — reads REAL Prowler S3 scan output, seeds DefectDojo,
bridges to Neo4j, enriches with CISA KEV + EPSS, and scores contextual risk.

Flow:
  1. Clear stale vulns from Neo4j
  2. Parse /tmp/prowler_out/prowler_s3.ocsf.json (real Prowler FAILs only)
  3. POST each finding to DefectDojo (component_name = bucket ID for bridge)
  4. Bridge: DefectDojo findings → Neo4j Vulnerability nodes + edges
  5. Enrich: CISA KEV + EPSS for any CVEs
  6. Score: contextual risk scoring on all asset-vuln pairs
  7. Print ranked results table

Run from engine/ directory:
  cd engine && python poc_pipeline.py
"""

import sys
import os
import json
import requests
from datetime import date
from neo4j import GraphDatabase

sys.path.insert(0, os.path.dirname(__file__))
from config import (
    NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD,
    DOJO_URL, DOJO_API_TOKEN, AWS_ACCOUNT_ID,
)

HEADERS      = {"Authorization": f"Token {DOJO_API_TOKEN}"}
TODAY        = date.today().isoformat()
PROWLER_JSON = "/tmp/prowler_out/prowler_full.ocsf.json"

# OCSF severity_id → DefectDojo severity string
SEVERITY_MAP = {
    1: "Informational", 2: "Low", 3: "Medium",
    4: "High",          5: "Critical", 99: "Critical",
}
NUMERICAL_MAP = {
    "Critical": "S0", "High": "S1", "Medium": "S2",
    "Low": "S3", "Informational": "S4",
}


# ── STEP 0: CLEAN STALE VULNS ──────────────────────────────────────────────

def clear_stale_vulns():
    print("\n[0/6] Clearing stale vulnerability nodes from Neo4j...")
    sys.stdout.flush()
    driver = GraphDatabase.driver(
        NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
    )
    with driver.session() as s:
        result = s.run("""
            MATCH (v:Vulnerability)
            DETACH DELETE v
            RETURN count(v) AS deleted
        """)
        deleted = result.single()["deleted"]
        # Also clear AttackPath and BlindSpots for fresh run
        s.run("MATCH (n:AttackPath) DETACH DELETE n")
        s.run("MATCH (n:BlindSpots) DETACH DELETE n")
    driver.close()
    print(f"  Cleared {deleted} stale vulnerability nodes")


# ── STEP 1: PARSE REAL PROWLER OUTPUT ─────────────────────────────────────

def parse_prowler_findings():
    """Parse FAILs from the real Prowler OCSF JSON, extract resource IDs."""
    print(f"\n[1/6] Parsing Prowler findings from {PROWLER_JSON}...")
    with open(PROWLER_JSON) as f:
        raw = json.load(f)

    findings = []
    for item in raw:
        if item.get("status_code") != "FAIL":
            continue
        resources = item.get("resources", [])
        if not resources:
            continue
        
        resource = resources[0]
        uid = resource.get("uid", "")
        name = resource.get("name", "")
        resource_type = resource.get("type", "")
        metadata = resource.get("data", {}).get("metadata", {})
        
        # Extract resource identifier based on type
        resource_id = None
        if "S3" in resource_type or "s3" in uid:
            # S3 bucket - extract bucket name
            resource_id = uid[len("arn:aws:s3:::"):] if uid.startswith("arn:aws:s3:::") else name
        elif "Ec2Instance" in resource_type or "instance" in uid:
            # EC2 instance - extract instance ID
            resource_id = metadata.get("id") or name
            if not resource_id and "instance/" in uid:
                resource_id = uid.split("instance/")[-1]
        elif "SecurityGroup" in resource_type:
            resource_id = metadata.get("id") or name
        elif "Vpc" in resource_type:
            resource_id = metadata.get("id") or name
        elif "iam" in uid.lower() or "IAM" in resource_type:
            # IAM role/user/policy — Cartography stores by name AND arn
            # uid = arn:aws:iam::123456789012:role/my-role → extract name
            if ":role/" in uid:
                resource_id = uid.split(":role/")[-1]
            elif ":user/" in uid:
                resource_id = uid.split(":user/")[-1]
            elif ":policy/" in uid:
                resource_id = uid.split(":policy/")[-1]
            else:
                resource_id = name or uid
        else:
            # Generic fallback
            resource_id = name or uid
        
        if not resource_id:
            continue

        severity_id = item.get("severity_id", 3)
        severity    = SEVERITY_MAP.get(severity_id, "Medium")
        title       = item.get("message", "") or item.get("finding", {}).get("uid", "Finding")
        desc        = item.get("finding", {}).get("desc", title)
        remediation = item.get("remediation", {}).get("desc", "")
        if remediation:
            desc += f"\n\nRemediation: {remediation}"

        findings.append({
            "resource_id":  resource_id,
            "resource_arn": uid,
            "title":        title[:500],
            "severity":     severity,
            "description":  desc[:2000],
        })

    print(f"  Parsed {len(findings)} FAIL findings across AWS resources")
    return findings


# ── STEP 2: SEED DEFECTDOJO ────────────────────────────────────────────────

def get_or_create_prod_type():
    resp = requests.get(f"{DOJO_URL}/api/v2/product_types/", headers=HEADERS, timeout=30)
    results = resp.json().get("results", [])
    if results:
        return results[0]["id"]
    resp = requests.post(f"{DOJO_URL}/api/v2/product_types/", headers=HEADERS,
                         json={"name": "Cloud Infrastructure"}, timeout=30)
    return resp.json()["id"]


def get_or_create_product(name, prod_type_id):
    resp = requests.get(f"{DOJO_URL}/api/v2/products/", headers=HEADERS, params={"name": name}, timeout=30)
    results = resp.json().get("results", [])
    if results:
        return results[0]["id"]
    resp = requests.post(f"{DOJO_URL}/api/v2/products/", headers=HEADERS,
                         json={"name": name, "prod_type": prod_type_id, "description": name}, timeout=30)
    return resp.json()["id"]


def get_or_create_engagement(product_id):
    resp = requests.get(f"{DOJO_URL}/api/v2/engagements/", headers=HEADERS,
                        params={"product": product_id, "name": "Prowler S3 Scan"}, timeout=30)
    results = resp.json().get("results", [])
    if results:
        return results[0]["id"]
    resp = requests.post(f"{DOJO_URL}/api/v2/engagements/", headers=HEADERS,
                         json={"product": product_id, "name": "Prowler S3 Scan",
                               "target_start": TODAY, "target_end": TODAY,
                               "engagement_type": "CI/CD", "status": "In Progress"}, timeout=30)
    return resp.json()["id"]


def get_or_create_test(engagement_id):
    resp = requests.get(f"{DOJO_URL}/api/v2/tests/", headers=HEADERS,
                        params={"engagement": engagement_id}, timeout=30)
    results = resp.json().get("results", [])
    tt = requests.get(f"{DOJO_URL}/api/v2/test_types/", headers=HEADERS, timeout=30).json().get("results", [])
    test_type_id = tt[0]["id"] if tt else 1
    if results:
        return results[0]["id"], test_type_id
    resp = requests.post(f"{DOJO_URL}/api/v2/tests/", headers=HEADERS,
                         json={"engagement": engagement_id, "test_type": test_type_id,
                               "target_start": TODAY + "T00:00:00Z",
                               "target_end":   TODAY + "T23:59:59Z",
                               "title": "Prowler S3 Automated Scan"}, timeout=30)
    return resp.json()["id"], test_type_id


def seed_defectdojo(findings):
    print(f"\n[2/6] Seeding {len(findings)} real Prowler findings into DefectDojo...")
    sys.stdout.flush()
    prod_type_id  = get_or_create_prod_type()
    product_id    = get_or_create_product(f"aws:account:{AWS_ACCOUNT_ID}", prod_type_id)
    engagement_id = get_or_create_engagement(product_id)
    test_id, test_type_id = get_or_create_test(engagement_id)

    created = skipped = 0
    for f in findings:
        payload = {
            "test":               test_id,
            "title":              f["title"],
            "severity":           f["severity"],
            "numerical_severity": NUMERICAL_MAP.get(f["severity"], "S2"),
            "description":        f["description"],
            "component_name":     f["resource_id"],  # ← bridge key: matches resource ID in Neo4j
            "component_version":  "latest",
            "file_path":          f["resource_arn"],  # ← also try ARN for matching
            "active":             True,
            "verified":           False,
            "false_p":            False,
            "duplicate":          False,
            "out_of_scope":       False,
            "found_by":           [test_type_id],
        }
        resp = requests.post(f"{DOJO_URL}/api/v2/findings/", headers=HEADERS, json=payload, timeout=30)
        if resp.status_code in (200, 201):
            created += 1
        else:
            skipped += 1
            if skipped <= 3:
                print(f"  WARN ({resp.status_code}): {resp.text[:120]}")
                sys.stdout.flush()

    print(f"  Created {created} findings, skipped {skipped}")
    sys.stdout.flush()
    return created


# ── STEP 3: BRIDGE ─────────────────────────────────────────────────────────

def run_bridge():
    print("\n[3/6] Bridging DefectDojo → Neo4j...")
    sys.stdout.flush()
    from bridge import Bridge
    b = Bridge(); b.sync(); b.close()


def run_enrichment():
    print("\n[4/6] Enriching with CISA KEV + EPSS...")
    sys.stdout.flush()
    from enrichers import Enricher
    e = Enricher(); e.run_all(); e.close()


def run_scoring():
    print("\n[5/6] Calculating contextual risk scores...")
    sys.stdout.flush()
    from risk_engine import RiskEngine
    r = RiskEngine(); r.run_all(); r.close()


# ── STEP 6: PRINT RESULTS ──────────────────────────────────────────────────

def check_iam_coverage():
    """Print IAM role scan coverage — shows what Cartography found vs what Prowler matched."""
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as s:
        roles = s.run("""
            MATCH (r:AWSRole)
            OPTIONAL MATCH (r)-[:HAS_VULNERABILITY]->(v:Vulnerability)
            RETURN r.name AS name, r.arn AS arn,
                   count(v) AS vuln_count
            ORDER BY vuln_count DESC
        """)
        rows = [dict(r) for r in roles]

        policies = s.run("""
            MATCH (r:AWSRole)-[:POLICY]->(p:AWSPolicy)
            RETURN r.name AS role, collect(p.name)[0..5] AS policies
            LIMIT 10
        """)
        pol_rows = [dict(r) for r in policies]

        ec2_roles = s.run("""
            MATCH (e:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(r:AWSRole)
            RETURN e.id AS ec2, r.name AS role
        """)
        ec2_role_rows = [dict(r) for r in ec2_roles]
    driver.close()

    print("\n── IAM Role Coverage ──")
    if not rows:
        print("  ⚠  No AWSRole nodes found. Run Cartography with --aws-requested-syncs \"s3,iam,ec2\" first.")
    else:
        scanned = sum(1 for r in rows if r["vuln_count"] > 0)
        print(f"  Roles in graph: {len(rows)}  |  Roles with findings: {scanned}")
        for r in rows[:20]:  # cap at 20 to avoid wall of text
            flag = "✓" if r["vuln_count"] > 0 else "○"
            print(f"  {flag} {str(r['name'] or r['arn']):<50} findings: {r['vuln_count']}")
        if len(rows) > 20:
            print(f"  ... and {len(rows) - 20} more roles")

    if pol_rows:
        print("\n── AWSRole → AWSPolicy Connections ──")
        for r in pol_rows:
            print(f"  {r['role']}: {', '.join(r['policies'])}")

    if ec2_role_rows:
        print("\n── EC2 → AWSRole (STS_ASSUMEROLE_ALLOW) ──")
        for r in ec2_role_rows:
            print(f"  {r['ec2']}  →  {r['role']}")
    elif rows:
        print("\n── EC2 → AWSRole: none found (STS_ASSUMEROLE_ALLOW edges missing)")
        print("   EC2 instance profiles may not have been synced by Cartography.")


def print_results():
    print("\n[6/6] Results:")
    driver = GraphDatabase.driver(
        NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
    )
    with driver.session() as s:
        rows = s.run("""
            MATCH (a)-[r:HAS_VULNERABILITY]->(v)
            WHERE r.contextual_risk_score IS NOT NULL
            RETURN
                a.id AS asset,
                labels(a)[0] AS type,
                v.title AS finding,
                v.severity AS severity,
                r.contextual_risk_score AS score,
                r.risk_exposure AS exposure,
                r.risk_blast_radius AS blast,
                r.risk_exploitability AS exploit,
                r.risk_sensitivity AS sensitivity,
                COALESCE(v.in_cisa_kev, false) AS kev
            ORDER BY r.contextual_risk_score DESC
            LIMIT 20
        """)
        results = [dict(r) for r in rows]

        bs = s.run("""
            MATCH (b:BlindSpots {id: 'current'})
            RETURN b.total_assets AS total, b.scanned_assets AS scanned,
                   b.coverage_pct AS pct
        """).single()

    driver.close()

    if not results:
        print("  No scored vulnerabilities found. Check bridge matching.")
        return

    print()
    print(f"  {'ASSET':<45} {'TYPE':<12} {'SEVERITY':<10} {'SCORE':>6}  "
          f"{'EXP':>4} {'BLAST':>5} {'EXPLOIT':>7}  KEV")
    print("  " + "─" * 100)
    for r in results:
        kev_flag = "🔴" if r["kev"] else "  "
        print(f"  {str(r['asset']):<45} {str(r['type']):<12} "
              f"{str(r['severity']):<10} {r['score']:>6.1f}  "
              f"{r['exposure']:>4.0f} {r['blast']:>5.0f} "
              f"{r['exploit']:>7.1f}  {kev_flag}")

    print()
    if bs:
        print(f"  Coverage: {bs['scanned']}/{bs['total']} assets "
              f"({bs['pct']:.1f}%)")
    print(f"  Total scored pairs: {len(results)}")
    print()
    print("  Open Grafana → http://localhost:3000 (admin/admin)")
    print("  Open DefectDojo → http://localhost:8080 (admin/admin)")
    print("  Open Neo4j → http://localhost:7474 (neo4j/changeme123)")


# ── MAIN ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("RISK PLATFORM — PRODUCTION PIPELINE (real Prowler data)")
    print("=" * 60)

    if not os.path.exists(PROWLER_JSON):
        print(f"ERROR: Prowler output not found at {PROWLER_JSON}")
        sys.exit(1)

    clear_stale_vulns()
    findings = parse_prowler_findings()

    if not findings:
        print("ERROR: No FAIL findings in Prowler output.")
        sys.exit(1)

    seed_defectdojo(findings)
    run_bridge()
    run_enrichment()
    run_scoring()
    print_results()
    check_iam_coverage()

    print("=" * 60)
    print("DONE")
    print("=" * 60)

