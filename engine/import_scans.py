# engine/import_scans.py

"""
Runs scanners and imports results into DefectDojo.
Product naming convention: "provider:type:identifier"
This convention is what makes the Bridge matching work.
"""

import subprocess
import requests
import os
import json
from datetime import date
from config import *


class ScanImporter:

    def __init__(self):
        self.headers = {
            "Authorization": f"Token {DOJO_API_TOKEN}"
        }
        os.makedirs(f"{SCAN_DIR}/prowler", exist_ok=True)
        os.makedirs(f"{SCAN_DIR}/trivy", exist_ok=True)
        self._prod_type_id = self._get_or_create_prod_type()

    def _get_or_create_prod_type(self):
        """Get first available product type ID or create one"""
        resp = requests.get(
            f"{DOJO_URL}/api/v2/product_types/",
            headers=self.headers
        )
        results = resp.json().get("results", [])
        if results:
            return results[0]["id"]
        # Create a default type if none exist
        resp = requests.post(
            f"{DOJO_URL}/api/v2/product_types/",
            headers=self.headers,
            json={"name": "Cloud Infrastructure"}
        )
        return resp.json()["id"]

    def run_all(self):
        self.run_prowler()
        self.run_trivy()

    # ── PROWLER ──

    def run_prowler(self):
        print(">>> Running Prowler...")
        subprocess.run([
            "prowler", "aws",
            "--output-formats", "json",
            "--output-directory", f"{SCAN_DIR}/prowler/"
        ], check=False)

        # Import to DefectDojo
        # Product name encodes the AWS account ID
        product_name = f"aws:account:{AWS_ACCOUNT_ID}"
        product_id = self._ensure_product(product_name)
        engagement_id = self._ensure_engagement(product_id)

        # Find prowler output files
        for f in os.listdir(f"{SCAN_DIR}/prowler/"):
            if f.endswith(".json"):
                filepath = f"{SCAN_DIR}/prowler/{f}"
                self._import_scan(
                    engagement_id, "Prowler", filepath
                )
                print(f"  Imported {f} to DefectDojo")

    # ── TRIVY ──

    def run_trivy(self):
        print(">>> Running Trivy...")
        
        # Set AWS profile for trivy
        import os
        os.environ['AWS_PROFILE'] = AWS_PROFILE

        # Get ECR images from Neo4j
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(
            NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
        )

        with driver.session() as session:
            result = session.run("""
                MATCH (repo:ECRRepository)
                RETURN repo.uri AS uri, repo.name AS name
            """)
            images = [dict(r) for r in result]
        driver.close()

        if not images:
            print("  No ECR images found in Neo4j. "
                  "Skipping Trivy image scans.")
            print("  Trying GitHub repos instead...")
            self._run_trivy_repos()
            return

        for image in images:
            name = image["name"]
            uri = image["uri"]
            output = f"{SCAN_DIR}/trivy/{name}.json"

            print(f"  Scanning {uri}...")
            subprocess.run([
                "trivy", "image",
                "--format", "json",
                "--output", output,
                f"{uri}:latest"
            ], check=False)

            if os.path.exists(output):
                # Product name encodes ECR repo name
                product_name = f"aws:ecr:{name}"
                product_id = self._ensure_product(product_name)
                engagement_id = self._ensure_engagement(product_id)
                self._import_scan(
                    engagement_id, "Trivy Scan", output
                )
                print(f"  Imported {name} to DefectDojo")

    def _run_trivy_repos(self):
        """Fallback: scan GitHub repos with Trivy"""
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver(
            NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
        )

        with driver.session() as session:
            result = session.run("""
                MATCH (repo:GitHubRepository)
                WHERE repo.archived = false
                RETURN repo.fullname AS fullname,
                       repo.url AS url,
                       repo.name AS name
                LIMIT 10
            """)
            repos = [dict(r) for r in result]
        driver.close()

        for repo in repos:
            name = repo["name"]
            clone_dir = f"./repos/{name}"
            output = f"{SCAN_DIR}/trivy/repo-{name}.json"

            print(f"  Cloning {repo['fullname']}...")
            subprocess.run([
                "git", "clone", "--depth", "1",
                repo["url"], clone_dir
            ], check=False)

            if os.path.exists(clone_dir):
                subprocess.run([
                    "trivy", "repo",
                    "--format", "json",
                    "--output", output,
                    clone_dir
                ], check=False)

                if os.path.exists(output):
                    product_name = f"github:repo:{repo['fullname']}"
                    product_id = self._ensure_product(product_name)
                    engagement_id = self._ensure_engagement(
                        product_id
                    )
                    self._import_scan(
                        engagement_id, "Trivy Scan", output
                    )

    # ── DEFECTDOJO HELPERS ──

    def _ensure_product(self, name):
        """Create DefectDojo product if it doesn't exist"""
        resp = requests.get(
            f"{DOJO_URL}/api/v2/products/",
            headers=self.headers,
            params={"name": name}
        )
        results = resp.json().get("results", [])
        if results:
            return results[0]["id"]

        resp = requests.post(
            f"{DOJO_URL}/api/v2/products/",
            headers=self.headers,
            json={
                "name": name,
                "prod_type": self._prod_type_id,
                "description": f"Auto-created for {name}"
            }
        )
        return resp.json()["id"]

    def _ensure_engagement(self, product_id):
        """Create engagement for scan results"""
        today = date.today().isoformat()
        resp = requests.post(
            f"{DOJO_URL}/api/v2/engagements/",
            headers=self.headers,
            json={
                "product": product_id,
                "name": "Automated Scan",
                "target_start": today,
                "target_end": today,
                "engagement_type": "CI/CD",
                "status": "In Progress"
            }
        )
        return resp.json()["id"]

    def _import_scan(self, engagement_id, scan_type, filepath):
        """Import a scan file into DefectDojo"""
        with open(filepath, "rb") as f:
            resp = requests.post(
                f"{DOJO_URL}/api/v2/import-scan/",
                headers={"Authorization": f"Token {DOJO_API_TOKEN}"},
                data={
                    "engagement": engagement_id,
                    "scan_type": scan_type,
                    "active": True,
                    "verified": False,
                    "minimum_severity": "Info"
                },
                files={"file": f}
            )
        if resp.status_code not in (200, 201):
            print(f"  WARNING: import failed ({resp.status_code}): "
                  f"{resp.text[:200]}")


if __name__ == "__main__":
    ScanImporter().run_all()