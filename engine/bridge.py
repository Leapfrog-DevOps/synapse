# engine/bridge.py

"""
Pulls findings from DefectDojo API.
Matches them to asset nodes in Neo4j using
product naming convention.
Creates Vulnerability nodes + HAS_VULNERABILITY edges.
"""

import requests
import json
from neo4j import GraphDatabase
from config import *


class Bridge:

    def __init__(self):
        self.driver = GraphDatabase.driver(
            NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
        )
        self.headers = {
            "Authorization": f"Token {DOJO_API_TOKEN}"
        }
        self.matched = 0
        self.orphaned = 0

    def sync(self):
        print(">>> Bridging DefectDojo → Neo4j...")

        products = self._get_products()
        findings = self._get_findings()

        # Map test_id → product for quick lookup
        test_product_map = self._build_test_product_map()

        with self.driver.session() as session:
            for finding in findings:
                test_id = finding.get("test")
                product_id = test_product_map.get(test_id)

                if not product_id or product_id not in products:
                    self.orphaned += 1
                    continue

                product_name = products[product_id]
                self._process_finding(
                    session, finding, product_name
                )

        # Write orphan summary
        self._write_orphan_summary()

        print(f"  Matched: {self.matched}")
        print(f"  Orphaned: {self.orphaned}")

    def _process_finding(self, session, finding, product_name):
        """Match one finding to a Neo4j asset and create link"""

        parts = product_name.split(":", 2)
        if len(parts) != 3:
            self.orphaned += 1
            return

        provider, res_type, identifier = parts

        # Common vuln params — built once, reused
        vuln_params = {
            "dojo_id": finding["id"],
            "title": finding.get("title", "")[:500],
            "severity": finding.get("severity", "Info"),
            "cve": finding.get("cve") or None,
            "cvss": finding.get("cvssv3_score") or None,
            "component_name": finding.get("component_name", "") or "",
            "component_version": finding.get("component_version", "") or "",
            "scanner": self._get_scanner_name(finding),
            "description": finding.get("description", "")[:2000],
            "created": finding.get("created", "2024-01-01T00:00:00Z"),
            "product_name": product_name,
        }

        if provider == "aws" and res_type == "account":
            # Prowler finding — component_name is resource name/ID, file_path is full ARN
            # Priority: ARN match first (precise), then name/id (broader)
            component = finding.get("component_name", "")
            filepath = finding.get("file_path", "")
            result = session.run("""
                OPTIONAL MATCH (a)
                WHERE a.arn = $filepath
                   OR a.arn = $component
                   OR a.id = $component
                   OR a.instanceid = $component
                   OR a.bucketname = $component
                   OR a.name = $component
                   OR a.id = $filepath
                   OR a.instanceid = $filepath
                WITH a LIMIT 1
                WHERE a IS NOT NULL
                MERGE (v:Vulnerability {dojo_id: $dojo_id})
                SET v.title = $title,
                    v.severity = $severity,
                    v.cve_id = $cve,
                    v.cvss = $cvss,
                    v.component = $component_name,
                    v.component_version = $component_version,
                    v.source = 'defectdojo',
                    v.scanner = $scanner,
                    v.type = CASE WHEN $cve IS NOT NULL THEN 'cve'
                                  ELSE 'misconfiguration' END,
                    v.description = $description,
                    v.first_found = $created,
                    v.dojo_product = $product_name
                MERGE (a)-[r:HAS_VULNERABILITY]->(v)
                SET r.detected_at = datetime($created),
                    r.scanner = $scanner,
                    r.dojo_finding_id = $dojo_id
                RETURN a.id AS asset_id
            """, parameters={**vuln_params,
                             "component": component,
                             "filepath": filepath})

        elif provider == "aws" and res_type == "ecr":
            result = session.run("""
                OPTIONAL MATCH (a:ECRRepository)
                WHERE a.name = $identifier OR a.uri CONTAINS $identifier
                WITH a LIMIT 1
                WHERE a IS NOT NULL
                MERGE (v:Vulnerability {dojo_id: $dojo_id})
                SET v.title = $title,
                    v.severity = $severity,
                    v.cve_id = $cve,
                    v.cvss = $cvss,
                    v.component = $component_name,
                    v.component_version = $component_version,
                    v.source = 'defectdojo',
                    v.scanner = $scanner,
                    v.type = CASE WHEN $cve IS NOT NULL THEN 'cve'
                                  ELSE 'misconfiguration' END,
                    v.description = $description,
                    v.first_found = $created,
                    v.dojo_product = $product_name
                MERGE (a)-[r:HAS_VULNERABILITY]->(v)
                SET r.detected_at = datetime($created),
                    r.scanner = $scanner,
                    r.dojo_finding_id = $dojo_id
                RETURN a.id AS asset_id
            """, parameters={**vuln_params, "identifier": identifier})

        elif provider == "github" and res_type == "repo":
            result = session.run("""
                OPTIONAL MATCH (a:GitHubRepository)
                WHERE a.fullname = $identifier OR a.name = $identifier
                WITH a LIMIT 1
                WHERE a IS NOT NULL
                MERGE (v:Vulnerability {dojo_id: $dojo_id})
                SET v.title = $title,
                    v.severity = $severity,
                    v.cve_id = $cve,
                    v.cvss = $cvss,
                    v.component = $component_name,
                    v.component_version = $component_version,
                    v.source = 'defectdojo',
                    v.scanner = $scanner,
                    v.type = CASE WHEN $cve IS NOT NULL THEN 'cve'
                                  ELSE 'misconfiguration' END,
                    v.description = $description,
                    v.first_found = $created,
                    v.dojo_product = $product_name
                MERGE (a)-[r:HAS_VULNERABILITY]->(v)
                SET r.detected_at = datetime($created),
                    r.scanner = $scanner,
                    r.dojo_finding_id = $dojo_id
                RETURN a.id AS asset_id
            """, parameters={**vuln_params, "identifier": identifier})

        else:
            self.orphaned += 1
            return

        record = result.single()
        if record and record["asset_id"]:
            self.matched += 1
        else:
            self.orphaned += 1

    def _get_products(self):
        """Get all products as {id: name}"""
        products = {}
        url = f"{DOJO_URL}/api/v2/products/?limit=500"
        resp = requests.get(url, headers=self.headers, timeout=30)
        for p in resp.json().get("results", []):
            products[p["id"]] = p["name"]
        return products

    def _get_findings(self):
        """Get all active findings from DefectDojo"""
        findings = []
        url = f"{DOJO_URL}/api/v2/findings/?active=true&limit=100"
        while url:
            resp = requests.get(url, headers=self.headers, timeout=30)
            data = resp.json()
            findings.extend(data.get("results", []))
            url = data.get("next")
        return findings

    def _build_test_product_map(self):
        """Map test_id → product_id using engagements bulk fetch"""
        mapping = {}
        # Fetch all engagements in one call (no N+1)
        eng_map = {}
        url = f"{DOJO_URL}/api/v2/engagements/?limit=500"
        while url:
            resp = requests.get(url, headers=self.headers, timeout=30)
            data = resp.json()
            for eng in data.get("results", []):
                eng_map[eng["id"]] = eng.get("product")
            url = data.get("next")

        # Now map test → engagement → product
        url = f"{DOJO_URL}/api/v2/tests/?limit=500"
        while url:
            resp = requests.get(url, headers=self.headers, timeout=30)
            data = resp.json()
            for test in data.get("results", []):
                eng_id = test.get("engagement")
                if eng_id and eng_id in eng_map:
                    mapping[test["id"]] = eng_map[eng_id]
            url = data.get("next")
        return mapping

    def _get_scanner_name(self, finding):
        found_by = finding.get("found_by", [])
        if found_by and len(found_by) > 0:
            return str(found_by[0])
        return "unknown"

    def _write_orphan_summary(self):
        """Write orphan count to Neo4j for blind spots tracking"""
        total = self.matched + self.orphaned
        match_rate = (self.matched / total * 100) if total > 0 else 0.0
        with self.driver.session() as session:
            session.run("""
                MERGE (m:PipelineMetadata {id: 'bridge'})
                SET m.last_run = datetime(),
                    m.matched = $matched,
                    m.orphaned = $orphaned,
                    m.match_rate = $match_rate
            """, parameters={
                "matched": self.matched,
                "orphaned": self.orphaned,
                "match_rate": match_rate,
            })

    def close(self):
        self.driver.close()


if __name__ == "__main__":
    b = Bridge()
    b.sync()
    b.close()