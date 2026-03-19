# engine/pipeline.py

"""
Single entry point. Runs the full pipeline in order.
Usage: python pipeline.py
"""

import subprocess
import sys
from config import *

def run_pipeline():
    print("=" * 60)
    print("SECURITY RISK VISIBILITY PLATFORM — PIPELINE")
    print("=" * 60)

    # Step 1: Cartography
    print("\n[1/5] Asset Discovery (Cartography)")
    print(f"  Using AWS Profile: {AWS_PROFILE}")
    print(f"  Using AWS Account: {AWS_ACCOUNT_ID}")
    
    # Set AWS profile for cartography
    import os
    os.environ['AWS_PROFILE'] = AWS_PROFILE
    
    subprocess.run([
        "cartography",
        "--neo4j-uri", NEO4J_URI,
        "--neo4j-user", NEO4J_USER,
        "--neo4j-password-env-var", "NEO4J_PASSWORD",
        "--aws-requested-syncs", "ec2:instance, ec2:security_group, ec2:vpc, s3, rds, iam, lambda_function",
        "--aws-best-effort-mode"
    ], check=False)

    # Step 2: Scan + Import to DefectDojo
    print("\n[2/5] Scanning + Import to DefectDojo")
    from import_scans import ScanImporter
    ScanImporter().run_all()

    # Step 3: Bridge (DefectDojo → Neo4j)
    print("\n[3/5] Bridging DefectDojo → Neo4j")
    from bridge import Bridge
    b = Bridge()
    b.sync()
    b.close()

    # Step 4: Enrichment
    print("\n[4/5] Enriching with KEV + EPSS")
    from enrichers import Enricher
    e = Enricher()
    e.run_all()
    e.close()

    # Step 5: Risk scoring
    print("\n[5/5] Calculating contextual risk scores")
    from risk_engine import RiskEngine
    r = RiskEngine()
    r.run_all()
    r.close()

    print("\n" + "=" * 60)
    print("PIPELINE COMPLETE")
    print("=" * 60)
    print(f"\nOpen these:")
    print(f"  Neo4j Browser: http://localhost:7474")
    print(f"  DefectDojo:    http://localhost:8080")
    print(f"  Grafana:       http://localhost:3000")
    print(f"\nTry this in Neo4j:")
    print(f"  MATCH (a)-[r:HAS_VULNERABILITY]->(v)")
    print(f"  RETURN a.id, v.cve_id, r.contextual_risk_score")
    print(f"  ORDER BY r.contextual_risk_score DESC LIMIT 20")


if __name__ == "__main__":
    run_pipeline()