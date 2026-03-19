# engine/enrichers.py

"""
Enriches Vulnerability nodes in Neo4j with:
  - CISA KEV: is this CVE actively exploited?
  - EPSS: what's the probability of exploitation?
"""

import requests
from neo4j import GraphDatabase
from config import *

KEV_URL = ("https://www.cisa.gov/sites/default/files/"
           "feeds/known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss"


class Enricher:

    def __init__(self):
        self.driver = GraphDatabase.driver(
            NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
        )

    def run_all(self):
        cve_ids = self._get_cve_ids()
        if not cve_ids:
            print(">>> Enrichment: no CVE-based vulnerabilities found, skipping.")
            return
        print(f">>> Enriching {len(cve_ids)} CVEs...")
        self._enrich_kev(cve_ids)
        self._enrich_epss(cve_ids)

    def _get_cve_ids(self):
        with self.driver.session() as session:
            result = session.run("""
                MATCH (v:Vulnerability)
                WHERE v.cve_id IS NOT NULL
                  AND v.cve_id STARTS WITH 'CVE-'
                RETURN v.cve_id AS cve_id
            """)
            return [r["cve_id"] for r in result]

    def _enrich_kev(self, cve_ids):
        print("  Fetching CISA KEV catalog...")
        resp = requests.get(KEV_URL)
        kev_cves = {
            v["cveID"]: v
            for v in resp.json().get("vulnerabilities", [])
        }
        print(f"  KEV catalog: {len(kev_cves)} CVEs")

        matched = 0
        with self.driver.session() as session:
            for cve_id in cve_ids:
                in_kev = cve_id in kev_cves
                kev = kev_cves.get(cve_id, {})

                session.run("""
                    MATCH (v:Vulnerability {cve_id: $cve_id})
                    SET v.in_cisa_kev = $in_kev,
                        v.actively_exploited = $in_kev,
                        v.kev_ransomware = $ransomware
                """, parameters={
                    "cve_id": cve_id,
                    "in_kev": in_kev,
                    "ransomware": kev.get(
                        "knownRansomwareCampaignUse", "Unknown"
                    )
                })
                if in_kev:
                    matched += 1

        print(f"  KEV: {matched}/{len(cve_ids)} actively exploited")

    def _enrich_epss(self, cve_ids):
        print("  Fetching EPSS scores...")
        matched = 0

        # EPSS API accepts batches of 30
        for i in range(0, len(cve_ids), 30):
            batch = cve_ids[i:i+30]
            cve_param = ",".join(batch)

            try:
                resp = requests.get(
                    f"{EPSS_URL}?cve={cve_param}",
                    timeout=10
                )
                data = resp.json()
            except Exception as e:
                print(f"  EPSS API error: {e}")
                continue

            with self.driver.session() as session:
                for entry in data.get("data", []):
                    session.run("""
                        MATCH (v:Vulnerability {cve_id: $cve_id})
                        SET v.epss_score = $epss,
                            v.epss_percentile = $pctile
                    """, parameters={
                        "cve_id": entry["cve"],
                        "epss": float(entry["epss"]),
                        "pctile": float(entry["percentile"])
                    })
                    matched += 1

        print(f"  EPSS: enriched {matched} CVEs")

    def close(self):
        self.driver.close()


if __name__ == "__main__":
    e = Enricher()
    e.run_all()
    e.close()