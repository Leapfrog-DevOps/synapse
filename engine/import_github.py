"""
Parses Prowler GitHub OCSF JSON and seeds findings into DefectDojo.

Product naming convention: github:repo:<owner/repo>
This matches the bridge.py handler for provider=github, res_type=repo.
"""

import json
import requests
from datetime import date

from config import DOJO_URL, DOJO_API_TOKEN

HEADERS = {"Authorization": f"Token {DOJO_API_TOKEN}"}
TODAY   = date.today().isoformat()

SEVERITY_MAP = {
    1: "Informational", 2: "Low", 3: "Medium",
    4: "High",          5: "Critical", 99: "Critical",
}
NUMERICAL_MAP = {
    "Critical": "S0", "High": "S1", "Medium": "S2",
    "Low": "S3", "Informational": "S4",
}


def _load_ocsf(path: str) -> list:
    """Load OCSF file that may be a JSON array, NDJSON, or multiple concatenated JSON values."""
    with open(path) as f:
        content = f.read().strip()
    decoder = json.JSONDecoder()
    results = []
    idx = 0
    while idx < len(content):
        # skip whitespace
        while idx < len(content) and content[idx] in ' \t\n\r':
            idx += 1
        if idx >= len(content):
            break
        obj, end = decoder.raw_decode(content, idx)
        if isinstance(obj, list):
            results.extend(obj)
        else:
            results.append(obj)
        idx = end
    return results


def parse_github_findings(ocsf_path: str) -> list:
    raw = _load_ocsf(ocsf_path)

    findings = []
    for item in raw:
        if item.get("status_code") != "FAIL":
            continue

        resources = item.get("resources", [])
        if not resources:
            continue

        resource = resources[0]
        meta     = resource.get("data", {}).get("metadata", {})
        full_name = meta.get("full_name", "")
        if not full_name:
            continue

        severity_id = item.get("severity_id", 3)
        severity    = SEVERITY_MAP.get(severity_id, "Medium")
        fi          = item.get("finding_info", {})
        title       = fi.get("title", item.get("message", ""))[:500]
        desc        = fi.get("desc", title)
        remediation = item.get("unmapped", {}).get("related_url", "")
        if remediation:
            desc += f"\n\nReference: {remediation}"

        findings.append({
            "full_name":  full_name,          # e.g. SafalKarkey/Synapse
            "title":      title,
            "severity":   severity,
            "description": desc[:2000],
            "check_id":   item.get("metadata", {}).get("event_code", ""),
        })

    print(f"  Parsed {len(findings)} FAIL findings from GitHub scan")
    return findings


def seed_github_findings(findings: list) -> int:
    if not findings:
        return 0

    # Group by repo so each repo gets one product/engagement/test
    by_repo: dict = {}
    for f in findings:
        by_repo.setdefault(f["full_name"], []).append(f)

    created = skipped = 0
    prod_type_id = _get_or_create_prod_type()

    for full_name, repo_findings in by_repo.items():
        product_name  = f"github:repo:{full_name}"
        product_id    = _get_or_create_product(product_name, prod_type_id)
        engagement_id = _get_or_create_engagement(product_id, full_name)
        test_id, test_type_id = _get_or_create_test(engagement_id, full_name)

        for f in repo_findings:
            payload = {
                "test":               test_id,
                "title":              f["title"],
                "severity":           f["severity"],
                "numerical_severity": NUMERICAL_MAP.get(f["severity"], "S2"),
                "description":        f["description"],
                "component_name":     full_name,   # bridge key
                "component_version":  "latest",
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

    print(f"  Created {created} findings, skipped {skipped}")
    return created


def _get_or_create_prod_type():
    resp = requests.get(f"{DOJO_URL}/api/v2/product_types/", headers=HEADERS, timeout=30)
    results = resp.json().get("results", [])
    if results:
        return results[0]["id"]
    resp = requests.post(f"{DOJO_URL}/api/v2/product_types/", headers=HEADERS,
                         json={"name": "Cloud Infrastructure"}, timeout=30)
    return resp.json()["id"]


def _get_or_create_product(name, prod_type_id):
    resp = requests.get(f"{DOJO_URL}/api/v2/products/", headers=HEADERS, params={"name": name}, timeout=30)
    results = resp.json().get("results", [])
    if results:
        return results[0]["id"]
    resp = requests.post(f"{DOJO_URL}/api/v2/products/", headers=HEADERS,
                         json={"name": name, "prod_type": prod_type_id, "description": name}, timeout=30)
    return resp.json()["id"]


def _get_or_create_engagement(product_id, repo_name):
    resp = requests.get(f"{DOJO_URL}/api/v2/engagements/", headers=HEADERS,
                        params={"product": product_id, "name": "Prowler GitHub Scan"}, timeout=30)
    results = resp.json().get("results", [])
    if results:
        return results[0]["id"]
    resp = requests.post(f"{DOJO_URL}/api/v2/engagements/", headers=HEADERS,
                         json={"product": product_id, "name": "Prowler GitHub Scan",
                               "target_start": TODAY, "target_end": TODAY,
                               "engagement_type": "CI/CD", "status": "In Progress"}, timeout=30)
    return resp.json()["id"]


def _get_or_create_test(engagement_id, repo_name):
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
                               "title": f"Prowler GitHub Scan — {repo_name}"}, timeout=30)
    return resp.json()["id"], test_type_id
