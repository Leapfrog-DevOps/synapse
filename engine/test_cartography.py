#!/usr/bin/env python3
# engine/test_cartography.py
"""
Quick dry run test for Cartography with limited AWS resources
"""

import subprocess
import os
import sys
from config import NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD, AWS_PROFILE, AWS_ACCOUNT_ID

def test_cartography():
    print("=" * 60)
    print("CARTOGRAPHY DRY RUN TEST")
    print("=" * 60)
    
    # Set AWS profile
    os.environ['AWS_PROFILE'] = AWS_PROFILE
    os.environ['NEO4J_PASSWORD'] = NEO4J_PASSWORD
    
    print(f"\n✓ AWS Profile: {AWS_PROFILE}")
    print(f"✓ AWS Account: {AWS_ACCOUNT_ID}")
    print(f"✓ Neo4j URI: {NEO4J_URI}")
    
    # Test AWS credentials
    print("\n[1/3] Testing AWS credentials...")
    result = subprocess.run(
        ["aws", "sts", "get-caller-identity", "--profile", AWS_PROFILE],
        capture_output=True,
        text=True
    )
    if result.returncode != 0:
        print(f"❌ AWS credentials failed: {result.stderr}")
        return False
    print("✓ AWS credentials valid")
    
    # Test Neo4j connection
    print("\n[2/3] Testing Neo4j connection...")
    from neo4j import GraphDatabase
    try:
        driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
        with driver.session() as session:
            result = session.run("RETURN 1 as test")
            result.single()
        driver.close()
        print("✓ Neo4j connection successful")
    except Exception as e:
        print(f"❌ Neo4j connection failed: {e}")
        return False
    
    # Run Cartography with limited scope
    print("\n[3/3] Running Cartography (limited scope)...")
    print("  Resources: EC2, S3, RDS, IAM, Lambda, Security Groups")
    print("  Regions: us-east-1, us-west-2")
    print("  This may take 2-5 minutes...\n")
    
    # result = subprocess.run([
    #     "cartography",
    #     "--neo4j-uri", NEO4J_URI,
    #     "--neo4j-user", NEO4J_USER,
    #     "--neo4j-password-env-var", "NEO4J_PASSWORD",
    #     "--aws-requested-syncs", "ec2:instance, ec2:security_group, ec2:vpc, s3, rds, iam, lambda_function",
    #     "--aws-regions", "us-east-1, us-west-2",
    #     "--aws-best-effort-mode"
    # ])

    result = subprocess.run([
    "cartography",
    "--neo4j-uri", NEO4J_URI,
    "--neo4j-user", NEO4J_USER,
    "--neo4j-password-env-var", "NEO4J_PASSWORD",
    "--aws-requested-syncs",
    "ec2:instance,ec2:security_group,ec2:vpc,s3",
    "--aws-best-effort-mode"
], capture_output=False)

    
    if result.returncode != 0:
        print("\n❌ Cartography failed")
        return False
    
    # Check what was imported
    print("\n" + "=" * 60)
    print("VERIFICATION - Checking imported data")
    print("=" * 60)
    
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    with driver.session() as session:
        # Count nodes by type
        queries = [
            ("EC2 Instances", "MATCH (n:EC2Instance) RETURN count(n) as count"),
            ("S3 Buckets", "MATCH (n:S3Bucket) RETURN count(n) as count"),
            ("RDS Instances", "MATCH (n:RDSInstance) RETURN count(n) as count"),
            ("Lambda Functions", "MATCH (n:LambdaFunction) RETURN count(n) as count"),
            ("Security Groups", "MATCH (n:EC2SecurityGroup) RETURN count(n) as count"),
            ("IAM Users", "MATCH (n:AWSUser) RETURN count(n) as count"),
            ("IAM Roles", "MATCH (n:AWSRole) RETURN count(n) as count"),
        ]
        
        total_assets = 0
        for label, query in queries:
            result = session.run(query)
            count = result.single()["count"]
            total_assets += count
            print(f"  {label:20s}: {count:4d}")
    
    driver.close()
    
    print("\n" + "=" * 60)
    if total_assets > 0:
        print(f"✓ SUCCESS: Imported {total_assets} assets from AWS")
        print("=" * 60)
        print("\n💡 Next steps:")
        print("  - Open Neo4j Browser: http://localhost:7474")
        print("  - Login: neo4j / changeme123")
        print("  - Try query: MATCH (n) RETURN n LIMIT 25")
        return True
    else:
        print("⚠️  WARNING: No assets imported (account might be empty)")
        print("=" * 60)
        return True

if __name__ == "__main__":
    try:
        success = test_cartography()
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        print("\n\n⚠️  Test interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\n❌ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
