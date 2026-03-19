# engine/risk_engine.py

"""
THE differentiator. Traverses Neo4j graph to calculate
contextual risk scores using:
  - Internet exposure (graph traversal)
  - Blast radius (graph traversal)
  - Exploitability (EPSS + KEV from enrichment)
  - Data sensitivity (graph traversal)
  - Confidence (scan coverage)

Also includes:
  - Attack path analysis
  - Blind spots detection
  - Plain English risk explanations
"""

from neo4j import GraphDatabase
from config import *


class RiskEngine:

    def __init__(self):
        self.driver = GraphDatabase.driver(
            NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
        )

    def run_all(self):
        self.score_all_pairs()
        self.detect_blind_spots()
        paths = self.find_attack_paths()
        print(f"  Found {len(paths)} attack paths")

    # ── SCORING ──

    def score_all_pairs(self):
        print(">>> Calculating contextual risk scores...")

        with self.driver.session() as session:
            pairs = session.run("""
                MATCH (a)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
                RETURN elementId(a) AS a_eid,
                       a.id AS a_id,
                       elementId(v) AS v_eid,
                       v.cve_id AS cve_id,
                       v.severity AS severity,
                       v.cvss AS cvss,
                       v.epss_score AS epss,
                       v.in_cisa_kev AS in_kev,
                       labels(a) AS a_labels
            """)
            pairs_list = [dict(r) for r in pairs]

        print(f"  Scoring {len(pairs_list)} asset-vuln pairs...")
        scored = 0

        for pair in pairs_list:
            scores = self._score_pair(pair)
            self._write_score(pair, scores)
            scored += 1

        print(f"  Scored: {scored}")

    def _score_pair(self, pair):
        with self.driver.session() as session:

            # Factor 1: Base severity (15%)
            cvss = float(pair.get("cvss") or 0)
            base = cvss * 10  # 0-10 → 0-100

            # Factor 2: Exposure (25%)
            asset_labels = pair.get("a_labels", [])
            is_github = "GitHubRepository" in asset_labels

            exposure = 0
            if is_github:
                # Public repo = fully exposed; no branch protection = exploitable CI/CD
                gh_result = session.run("""
                    MATCH (a) WHERE elementId(a) = $eid
                    RETURN a.private  AS is_private,
                           a.archived AS is_archived
                """, parameters={"eid": pair["a_eid"]})
                gh = gh_result.single()
                if gh:
                    if not gh["is_private"]:
                        exposure += 60   # public repo
                    else:
                        exposure += 20   # private but still internet-accessible via GitHub
                    if gh["is_archived"]:
                        exposure = max(exposure - 20, 0)  # archived = lower active risk
                exposure = min(exposure, 100)
            else:
                # AWS exposure scoring
                exp_result = session.run("""
                    MATCH (a) WHERE elementId(a) = $eid
                    OPTIONAL MATCH (a)-[:STS_ASSUMEROLE_ALLOW]->(role:AWSRole)
                                      -[:POLICY]->(pol:AWSPolicy)
                    WHERE pol.name CONTAINS 'Admin'
                       OR pol.name CONTAINS 'FullAccess'
                       OR pol.name = 'AdministratorAccess'
                    RETURN
                        labels(a)[0] AS asset_type,
                        a.publicipaddress IS NOT NULL
                            OR a.public_ip IS NOT NULL AS has_public_ip,
                        COALESCE(a.anonymous_access_block_public_acls, true)
                            = false
                            OR COALESCE(a.anonymous_access_block_public_policy, true)
                            = false AS s3_public_acl,
                        COALESCE(a.anonymous_access_ignore_public_acls, true)
                            = false AS s3_public_ignore,
                        count(DISTINCT pol) > 0 AS has_admin_role
                """, parameters={"eid": pair["a_eid"]})
                exp = exp_result.single()
                if exp:
                    if exp["has_public_ip"]:
                        exposure += 50
                    if exp.get("s3_public_acl"):
                        exposure += 50
                    elif exp.get("s3_public_ignore"):
                        exposure += 25
                    if exp.get("has_admin_role"):
                        exposure += 40
                    if exp["asset_type"] == "EC2Instance":
                        sg_result = session.run("""
                            MATCH (a) WHERE elementId(a) = $eid
                            OPTIONAL MATCH (a)-[:MEMBER_OF_EC2_SECURITY_GROUP]
                                           ->(sg:EC2SecurityGroup)
                            WHERE sg.inbound_permissions_json CONTAINS '"0.0.0.0/0"'
                            RETURN count(sg) > 0 AS has_open_sg
                        """, parameters={"eid": pair["a_eid"]})
                        sg = sg_result.single()
                        if sg and sg["has_open_sg"]:
                            exposure += 30
                exposure = min(exposure, 100)

            # Factor 3: Blast radius (25%)
            if is_github:
                # Repos in same org share CI/CD secrets and deploy keys
                blast_result = session.run("""
                    MATCH (a) WHERE elementId(a) = $eid
                    OPTIONAL MATCH (org:GitHubOrganization)-[:OWNER]->(a)
                    OPTIONAL MATCH (org)-[:OWNER]->(sibling:GitHubRepository)
                    WHERE sibling <> a
                    RETURN count(DISTINCT sibling) AS sibling_count
                """, parameters={"eid": pair["a_eid"]})
                blast = blast_result.single()
                siblings = blast["sibling_count"] if blast else 0
                if siblings >= 10:  blast_radius = 80
                elif siblings >= 3: blast_radius = 50
                elif siblings >= 1: blast_radius = 30
                else:               blast_radius = 15
                store_count = siblings
                admin_policies = 0
            else:
                blast_result = session.run("""
                    MATCH (a) WHERE elementId(a) = $eid
                    OPTIONAL MATCH path = (a)-[*1..4]->(target)
                    WHERE target:S3Bucket
                       OR target:RDSInstance
                       OR target:DynamoDBTable
                    WITH a, count(DISTINCT target) AS store_count
                    OPTIONAL MATCH (a)-[:STS_ASSUMEROLE_ALLOW]->(role:AWSRole)
                                      -[:POLICY]->(pol:AWSPolicy)
                    WHERE pol.name CONTAINS 'Admin'
                       OR pol.name CONTAINS 'FullAccess'
                       OR pol.name = 'AdministratorAccess'
                    RETURN store_count,
                           count(DISTINCT pol) AS admin_policy_count
                """, parameters={"eid": pair["a_eid"]})
                blast = blast_result.single()
                store_count    = blast["store_count"]       if blast else 0
                admin_policies = blast["admin_policy_count"] if blast else 0
                if admin_policies > 0: blast_radius = 100
                elif store_count >= 5: blast_radius = 100
                elif store_count >= 3: blast_radius = 80
                elif store_count >= 1: blast_radius = 50
                else:                  blast_radius = 10

            # Factor 4: Exploitability (20%)
            epss = float(pair.get("epss") or 0)
            in_kev = pair.get("in_kev") or False
            exploitability = epss * 70
            if in_kev: exploitability += 30
            exploitability = min(exploitability, 100)

            # Factor 5: Data sensitivity (15%)
            sens_result = session.run("""
                MATCH (a) WHERE elementId(a) = $eid
                WITH a,
                     toLower(a.id + '' + COALESCE(a.name, '') + COALESCE(a.fullname, '')) AS self_name
                OPTIONAL MATCH (a)-[*1..4]->(d)
                WHERE (d:S3Bucket OR d:RDSInstance)
                  AND (d.id CONTAINS 'prod'
                    OR d.id CONTAINS 'customer'
                    OR d.id CONTAINS 'pii'
                    OR d.id CONTAINS 'payment'
                    OR d.id CONTAINS 'backup'
                    OR d.id CONTAINS 'secret')
                WITH a, self_name,
                     count(d) AS sensitive_count,
                     collect(d.id) AS sensitive_names,
                     (self_name CONTAINS 'prod'
                      OR self_name CONTAINS 'customer'
                      OR self_name CONTAINS 'pii'
                      OR self_name CONTAINS 'payment'
                      OR self_name CONTAINS 'backup'
                      OR self_name CONTAINS 'secret'
                      OR self_name CONTAINS 'infra'
                      OR self_name CONTAINS 'deploy'
                      OR self_name CONTAINS 'k8s'
                      OR self_name CONTAINS 'synapse') AS self_sensitive
                RETURN sensitive_count, sensitive_names, self_sensitive
            """, parameters={"eid": pair["a_eid"]})

            sens = sens_result.single()
            s_count = sens["sensitive_count"] if sens else 0
            self_sensitive = sens["self_sensitive"] if sens else False
            if self_sensitive: s_count = max(s_count, 1)
            if s_count >= 3: sensitivity = 100
            elif s_count >= 1: sensitivity = 70
            else: sensitivity = 20

            # Weighted score
            raw = (base * 0.15 +
                   exposure * 0.25 +
                   blast_radius * 0.25 +
                   exploitability * 0.20 +
                   sensitivity * 0.15)

            # Confidence
            confidence = 0.7  # Base
            if epss: confidence += 0.1
            if in_kev is not None: confidence += 0.1
            if store_count > 0: confidence += 0.1
            confidence = min(confidence, 1.0)

            final = round(raw * confidence, 1)

            return {
                "score": final,
                "base": base,
                "exposure": exposure,
                "blast_radius": blast_radius,
                "exploitability": exploitability,
                "sensitivity": sensitivity,
                "confidence": confidence,
                "sensitive_stores": (
                    sens["sensitive_names"] if sens else []
                ),
                "store_count": store_count
            }

    def _write_score(self, pair, scores):
        with self.driver.session() as session:
            session.run("""
                MATCH (a)-[r:HAS_VULNERABILITY]->(v)
                WHERE elementId(a) = $a_eid
                  AND elementId(v) = $v_eid
                SET r.contextual_risk_score = $score,
                    r.risk_base = $base,
                    r.risk_exposure = $exposure,
                    r.risk_blast_radius = $blast,
                    r.risk_exploitability = $exploit,
                    r.risk_sensitivity = $sensitivity,
                    r.risk_confidence = $confidence,
                    r.risk_scored_at = datetime()
            """, parameters={
                "a_eid": pair["a_eid"],
                "v_eid": pair["v_eid"],
                "score": scores["score"],
                "base": scores["base"],
                "exposure": scores["exposure"],
                "blast": scores["blast_radius"],
                "exploit": scores["exploitability"],
                "sensitivity": scores["sensitivity"],
                "confidence": scores["confidence"]
            })

    # ── ATTACK PATHS ──

    def find_attack_paths(self):
        print(">>> Finding attack paths...")
        with self.driver.session() as session:
            result = session.run("""
                MATCH (entry)-[:HAS_VULNERABILITY]->(vuln)
                WHERE entry.publicipaddress IS NOT NULL
                   OR entry.public_ip IS NOT NULL
                   OR exists((entry)-[:STS_ASSUMEROLE_ALLOW]->(:AWSRole)
                              -[:POLICY]->(:AWSPolicy))

                MATCH path = (entry)-[*1..4]->(target)
                WHERE target:S3Bucket OR target:RDSInstance
                   OR target:AWSRole

                RETURN
                    entry.id AS entry_point,
                    vuln.cve_id AS vulnerability,
                    vuln.severity AS severity,
                    vuln.in_cisa_kev AS actively_exploited,
                    [n IN nodes(path) | coalesce(n.id, n.name, 'unknown')] 
                        AS path_nodes,
                    [r IN relationships(path) | type(r)] 
                        AS path_rels,
                    target.id AS target,
                    labels(target)[0] AS target_type,
                    length(path) AS hops
                ORDER BY vuln.epss_score DESC, hops ASC
                LIMIT 20
            """)
            paths = [dict(r) for r in result]

            # Write paths to Neo4j for Grafana
            for i, p in enumerate(paths):
                session.run("""
                    MERGE (ap:AttackPath {id: $id})
                    SET ap.entry_point = $entry,
                        ap.vulnerability = $vuln,
                        ap.severity = $severity,
                        ap.target = $target,
                        ap.target_type = $target_type,
                        ap.hops = $hops,
                        ap.actively_exploited = $exploited,
                        ap.path = $path_str,
                        ap.calculated_at = datetime()
                """, parameters={
                    "id": f"path-{i}",
                    "entry": p["entry_point"],
                    "vuln": p["vulnerability"],
                    "severity": p["severity"],
                    "target": p["target"],
                    "target_type": p["target_type"],
                    "hops": p["hops"],
                    "exploited": p.get("actively_exploited", False),
                    "path_str": " → ".join(p["path_nodes"])
                })

            return paths

    # ── BLIND SPOTS ──

    def detect_blind_spots(self):
        print(">>> Detecting blind spots...")
        with self.driver.session() as session:

            # Overall coverage — include AWSRole (Cartography label)
            coverage = session.run("""
                MATCH (a)
                WHERE a:EC2Instance OR a:S3Bucket
                   OR a:RDSInstance OR a:LambdaFunction
                   OR a:AWSRole OR a:GitHubRepository
                WITH count(a) AS total

                OPTIONAL MATCH (scanned)
                    -[:HAS_VULNERABILITY]->()
                WHERE scanned:EC2Instance OR scanned:S3Bucket
                   OR scanned:RDSInstance OR scanned:LambdaFunction
                   OR scanned:AWSRole OR scanned:GitHubRepository

                WITH total,
                     count(DISTINCT scanned) AS scanned_count
                RETURN total, scanned_count,
                       CASE WHEN total > 0
                           THEN toFloat(scanned_count)/total*100
                           ELSE 0
                       END AS pct
            """).single()

            # Unscanned assets
            unscanned = session.run("""
                MATCH (a)
                WHERE (a:EC2Instance OR a:S3Bucket
                    OR a:RDSInstance OR a:LambdaFunction
                    OR a:AWSRole OR a:GitHubRepository)
                  AND NOT exists((a)-[:HAS_VULNERABILITY]->())
                RETURN labels(a)[0] AS type,
                       a.id AS id
                LIMIT 50
            """)

            # Write to Neo4j for Grafana
            session.run("""
                MERGE (bs:BlindSpots {id: 'current'})
                SET bs.total_assets = $total,
                    bs.scanned_assets = $scanned,
                    bs.coverage_pct = $pct,
                    bs.unscanned_count = $total - $scanned,
                    bs.calculated_at = datetime()
            """, parameters={
                "total": coverage["total"] if coverage else 0,
                "scanned": coverage["scanned_count"] 
                    if coverage else 0,
                "pct": coverage["pct"] if coverage else 0
            })

            total = coverage["total"] if coverage else 0
            scanned = coverage["scanned_count"] if coverage else 0
            print(f"  Coverage: {scanned}/{total} assets scanned "
                  f"({coverage['pct']:.1f}%)" if coverage else "")

    def close(self):
        self.driver.close()


if __name__ == "__main__":
    r = RiskEngine()
    r.run_all()
    r.close()