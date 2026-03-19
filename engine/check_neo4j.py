#!/usr/bin/env python3
# engine/check_neo4j.py
"""
Quick script to check what's already in Neo4j
"""

from neo4j import GraphDatabase
from config import NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD

def check_data():
    print("=" * 60)
    print("NEO4J DATA CHECK")
    print("=" * 60)
    
    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    
    with driver.session() as session:
        # Get all node labels
        print("\n📊 Assets in Neo4j:\n")
        
        queries = [
            ("EC2 Instances", "MATCH (n:EC2Instance) RETURN count(n) as count"),
            ("S3 Buckets", "MATCH (n:S3Bucket) RETURN count(n) as count"),
            ("RDS Instances", "MATCH (n:RDSInstance) RETURN count(n) as count"),
            ("Lambda Functions", "MATCH (n:LambdaFunction) RETURN count(n) as count"),
            ("Security Groups", "MATCH (n:EC2SecurityGroup) RETURN count(n) as count"),
            ("VPCs", "MATCH (n:AWSVpc) RETURN count(n) as count"),
            ("Subnets", "MATCH (n:EC2Subnet) RETURN count(n) as count"),
            ("IAM Users", "MATCH (n:AWSUser) RETURN count(n) as count"),
            ("IAM Roles", "MATCH (n:AWSRole) RETURN count(n) as count"),
            ("IAM Policies", "MATCH (n:AWSPolicy) RETURN count(n) as count"),
        ]
        
        total = 0
        for label, query in queries:
            result = session.run(query)
            count = result.single()["count"]
            if count > 0:
                print(f"  ✓ {label:25s}: {count:4d}")
                total += count
            else:
                print(f"    {label:25s}: {count:4d}")
        
        print("\n" + "-" * 60)
        print(f"  TOTAL ASSETS: {total}")
        print("=" * 60)
        
        # Sample some data
        if total > 0:
            print("\n📋 Sample EC2 Instances:")
            result = session.run("""
                MATCH (n:EC2Instance)
                RETURN n.id as id, n.instanceid as instance_id, 
                       n.publicipaddress as public_ip, n.state as state
                LIMIT 5
            """)
            for record in result:
                print(f"  • {record['instance_id']} - {record['state']} - {record.get('public_ip', 'no public IP')}")
            
            print("\n📋 Sample S3 Buckets:")
            result = session.run("""
                MATCH (n:S3Bucket)
                RETURN n.id as id, n.name as name
                LIMIT 5
            """)
            for record in result:
                print(f"  • {record['name']}")
            
            print("\n📋 Sample Security Groups:")
            result = session.run("""
                MATCH (sg:EC2SecurityGroup)
                RETURN sg.id as id, sg.groupid as group_id, sg.name as name
                LIMIT 5
            """)
            for record in result:
                print(f"  • {record['group_id']} - {record.get('name', 'unnamed')}")
        
        # Check for relationships
        print("\n🔗 Relationships:")
        result = session.run("""
            MATCH ()-[r]->()
            RETURN type(r) as rel_type, count(r) as count
            ORDER BY count DESC
            LIMIT 10
        """)
        for record in result:
            print(f"  • {record['rel_type']:40s}: {record['count']:5d}")
    
    driver.close()
    
    print("\n💡 Next: Open Neo4j Browser at http://localhost:7474")
    print("   Login: neo4j / changeme123")
    print("   Try: MATCH (n) RETURN n LIMIT 25")

if __name__ == "__main__":
    check_data()
