# engine/config.py

import os

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "changeme123")

DOJO_URL = os.getenv("DOJO_URL", "http://localhost:8080")
DOJO_API_TOKEN = os.getenv("DOJO_API_TOKEN", "")

AWS_ACCOUNT_ID = os.getenv("AWS_ACCOUNT_ID", "")
AWS_PROFILE = os.getenv("AWS_PROFILE", "")

SCAN_DIR = os.getenv("SCAN_DIR", "./scans")