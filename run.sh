#!/bin/bash

# run.sh — one command to run the full pipeline

set -e

echo "Loading environment..."
source .env
export NEO4J_PASSWORD
export AWS_ACCESS_KEY_ID
export AWS_SECRET_ACCESS_KEY
export AWS_DEFAULT_REGION
export DOJO_API_TOKEN

cd engine
python pipeline.py