## Neo4j Visualization Guide

### 1. Access Neo4j Browser
Open in your browser: http://localhost:7474

Login:
- Username: neo4j
- Password: changeme123

---

### 2. Quick Visualization Queries

#### See All Your S3 Buckets with Vulnerabilities
```cypher
MATCH (s:S3Bucket)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
RETURN s, r, v
LIMIT 25
```

#### See Risk Scores (Most Important!)
```cypher
MATCH (s:S3Bucket)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
WHERE r.contextual_risk_score IS NOT NULL
RETURN s, r, v
ORDER BY r.contextual_risk_score DESC
LIMIT 10
```

#### All Assets Overview
```cypher
MATCH (n)
RETURN n
LIMIT 100
```

#### S3 Buckets Only
```cypher
MATCH (s:S3Bucket)
RETURN s
LIMIT 25
```

#### IAM Roles and Policies
```cypher
MATCH (role:AWSRole)-[r]->(policy:AWSPolicy)
RETURN role, r, policy
LIMIT 20
```

#### See the Full Graph Structure
```cypher
CALL db.schema.visualization()
```

---

### 3. Explore Your Risk Scores (Table View)

```cypher
MATCH (s:S3Bucket)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
WHERE r.contextual_risk_score IS NOT NULL
RETURN 
  s.name as Bucket,
  v.cve_id as CVE,
  v.severity as Severity,
  v.title as Issue,
  r.contextual_risk_score as RiskScore,
  r.risk_confidence as Confidence,
  r.risk_exposure as Exposure,
  r.risk_sensitivity as Sensitivity
ORDER BY RiskScore DESC
```

---

### 4. Pro Tips

**Change View Mode:**
- Click the icons at the top: Graph 📊 / Table 📋 / Text 📄 / Code 💻

**Style Your Nodes:**
- Click on a node type in the legend (bottom)
- Choose different colors, sizes, captions

**Expand Relationships:**
- Double-click any node to see its connections
- Or click node and choose "Expand"

**Search:**
- Use the search bar at top to find specific buckets/resources

---

### 5. Demo Queries (For Your Presentation)

#### Show High-Risk Assets
```cypher
MATCH (s:S3Bucket)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
WHERE r.contextual_risk_score > 10
RETURN s.name as Asset, 
       v.title as Vulnerability,
       r.contextual_risk_score as Risk
ORDER BY Risk DESC
```

#### Show Assets WITHOUT Vulnerabilities (Blind Spots)
```cypher
MATCH (s:S3Bucket)
WHERE NOT (s)-[:HAS_VULNERABILITY]->()
RETURN s.name as Unscanned_Bucket
LIMIT 20
```

#### Coverage Statistics
```cypher
MATCH (s:S3Bucket)
WITH count(s) as total
MATCH (s2:S3Bucket)-[:HAS_VULNERABILITY]->()
WITH total, count(DISTINCT s2) as scanned
RETURN total, scanned, 
       round(toFloat(scanned)/total*100, 1) as coverage_pct
```

---

### 6. Export for Demo

**Take Screenshots:**
1. Run a query
2. Style it nicely
3. Screenshot for your presentation

**Export Data:**
- Click download icon to export to JSON/CSV
- Use for reports or external dashboards
