# 📊 Grafana Visualization Access Guide

## 🚀 Quick Access

**URL:** http://localhost:3000

**Login:**
- Username: `admin`
- Password: `admin` (you'll be prompted to change it - skip for demo)

---

## 📈 Your Dashboards

### 1. Security Risk Overview Dashboard
After logging in:
1. Click **"Dashboards"** in the left menu (4 squares icon)
2. Look for **"Security Risk Overview"**
3. Click to open

### What You'll See:
- **Top 10 Highest Risk Assets** - Table showing your riskiest S3 buckets
- **Total Vulnerabilities** - Count of all vulns
- **High Severity Count** - Critical/High severity issues
- **Total Assets** - Number of S3 buckets
- **Coverage %** - What percentage of assets are scanned
- **Risk Score Distribution** - Bar chart of risk scores
- **Unscanned Assets** - Blind spots in your coverage
- **Vulnerability Details** - Full breakdown with all risk factors

---

## 🔧 Setup Notes

### If Dashboard Doesn't Appear:
1. Wait 30 seconds for Grafana to fully start
2. Refresh the browser
3. Go to: **Configuration → Data Sources** → Verify "Neo4j" is there
4. If Neo4j plugin missing:
   - Docker logs: `docker compose logs grafana`
   - May need to manually install plugin

### Manual Dashboard Import:
If auto-provisioning fails:
1. Click **"+" → "Import"** in left menu
2. Click **"Upload JSON file"**
3. Select: `grafana/dashboards/risk-overview.json`
4. Choose **Neo4j** as data source
5. Click **"Import"**

---

## 🎯 Demo Tips

### Best Panels to Show:
1. **Risk Score Distribution** - Shows your contextual risk algorithm in action
2. **Top 10 Highest Risk** - Proves prioritization works
3. **Coverage Gauge** - Shows you track blind spots
4. **Vulnerability Details** - Full transparency (exposure, blast radius, sensitivity)

### Refresh Data:
- Dashboard auto-refreshes every 30 seconds
- Manual refresh: Click 🔄 icon at top right

### Time Range:
- Not relevant for this data (it's current state)
- Can ignore time picker at top right

---

## 🎨 Customization (Optional)

### Edit Panels:
1. Click panel title → "Edit"
2. Modify Cypher query in "Query" section
3. Change visualization type in "Visualization" dropdown
4. Click "Apply" to save

### Add New Panel:
1. Click "Add panel" icon at top
2. Choose visualization type
3. Write Cypher query
4. Style and save

---

## 🐛 Troubleshooting

### "No data" in panels:
```bash
# Check if data exists in Neo4j
docker compose logs neo4j

# Re-run test to create data
cd engine && python test_full_flow.py
```

### Neo4j plugin not loading:
```bash
# Check Grafana logs
docker compose logs grafana | grep -i neo4j

# Restart Grafana
docker compose restart grafana
```

### Connection refused:
```bash
# Make sure both services are running
docker compose ps

# Should see neo4j and grafana both "Up"
```

---

## 📸 For Your Demo

**Take Screenshots of:**
1. Risk Score Distribution (shows your algorithm)
2. Top 10 table (proves it works)
3. Coverage gauge (blind spots detection)

**Talking Points:**
- "This is real AWS data from Cartography"
- "Risk scores are calculated using graph traversal"
- "Notice how we factor in exposure, blast radius, and sensitivity"
- "The coverage metric shows we're honest about limitations"
