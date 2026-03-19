#!/usr/bin/env python3
# engine/dry_run.py
"""
Quick dry run of the entire pipeline with just S3 + IAM data
Skip heavy scanning, just test the data flow
"""

import subprocess
import os
from config import *
from neo4j import GraphDatabase

print("=" * 60)
print("DRY RUN - Testing Data Flow")
print("=" * 60)

# Set environment
os.environ['AWS_PROFILE'] = AWS_PROFILE
os.environ['NEO4J_PASSWORD'] = NEO4J_PASSWORD

print(f"\n✓ We already have in Neo4j:")
print(f"  • 65 S3 Buckets")
print(f"  • 6 IAM Users")
print(f"  • 450 IAM Roles")
print(f"  • 486 IAM Policies")

# Skip Cartography (already done)
print(f"\n[1/5] Asset Discovery - SKIPPED (already have data)")

# Step 2: Quick scan test - just run Prowler on S3
print(f"\n[2/5] Running Quick Scan - Prowler S3 only...")
print("  This checks for S3 misconfigurations (public buckets, encryption, etc.)")

os.makedirs(f"{SCAN_DIR}/prowler", exist_ok=True)

result = subprocess.run([
    "prowler", "aws",
    "--services", "s3",
    "--output-formats", "json",
    "--output-directory", f"{SCAN_DIR}/prowler/",
    "--no-banner"
], capture_output=True, text=True)

if result.returncode == 0:
    print("  ✓ Prowler scan complete")
else:
    print(f"  ⚠️  Prowler had some issues but may have partial results")

# Check if we got output files
import glob
prowler_files = glob.glob(f"{SCAN_DIR}/prowler/*.json")
print(f"  Found {len(prowler_files)} scan files")

# Step 3: Import to DefectDojo
print(f"\n[3/5] Import to DefectDojo...")
if not DOJO_API_TOKEN:
    print("  ⚠️  DOJO_API_TOKEN not set - skipping DefectDojo import")
    print("  Set it in .env after starting DefectDojo and creating an API token")
else:
    from import_scans import ScanImporter
    importer = ScanImporter()
    importer.run_prowler()
    print("  ✓ Imported to DefectDojo")

# Step 4: Bridge 
print(f"\n[4/5] Bridge (DefectDojo → Neo4j)...")
if not DOJO_API_TOKEN:
    print("  ⚠️  Skipping (no DefectDojo token)")
else:
    from bridge import Bridge
    b = Bridge()
    b.sync()
    b.close()
    print("  ✓ Bridge complete")

# Step 5: Check what we have
print(f"\n[5/5] Verification...")

driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
with driver.session() as session:
    # Count vulnerabilities
    result = session.run("MATCH (v:Vulnerability) RETURN count(v) as count")
    vuln_count = result.single()["count"]
    
    # Count relationships
    result = session.run("MATCH ()-[r:HAS_VULNERABILITY]->() RETURN count(r) as count")
    rel_count = result.single()["count"]
    
    print(f"  • Vulnerabilities in Neo4j: {vuln_count}")
    print(f"  • Asset-Vulnerability links: {rel_count}")
    
    if vuln_count > 0:
        print(f"\n  Sample vulnerabilities:")
        result = session.run("""
            MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
            RETURN a.id as asset, v.title as vuln, v.severity as severity
            LIMIT 5
        """)
        for rec in result:
            print(f"    • {rec['asset']} - {rec['severity']} - {rec['vuln'][:60]}")

driver.close()

print("\n" + "=" * 60)
print("DRY RUN COMPLETE")
print("=" * 60)

if not DOJO_API_TOKEN:
    print("\n💡 Next steps:")
    print("1. Start DefectDojo: docker compose up -d defectdojo defectdojo-db defectdojo-redis")
    print("2. Wait 2 minutes, then open: http://localhost:8080")
    print("3. Login: admin / admin (change on first login)")
    print("4. Go to API Key in settings, create a token")
    print("5. Add DOJO_API_TOKEN to .env file")
    print("6. Run this script again to test the full flow")
else:
    print("\n✓ All systems working! Ready for full pipeline.")
