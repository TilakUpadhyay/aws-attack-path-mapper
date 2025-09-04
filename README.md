# AWS Attack Path Mapper (aws-attack-path-mapper)

Graph-based visibility into AWS privilege escalation and attack paths. Think BloodHound, but for AWS.

## Why SOCs need this
Complex IAM policies and trust relationships make privilege escalation opaque. This tool ingests IAM and optional AWS Config data, builds an attack graph, and highlights potential escalation chains.

## Features
- Collect IAM users, roles, policies, and trust relationships (boto3)
- Build attack graph with NetworkX (users, roles, policies, services)
- Detect likely escalation chains (e.g., user → role → admin)
- Export to JSON or Neo4j (for visualization)
- CLI `awsapm` for end-to-end workflow

## Quickstart
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Collect
python -m src.cli collect --output data/iam.json

# Build graph
python -m src.cli build-graph --input data/iam.json --output data/graph.json

# Export JSON
python -m src.cli export --input data/graph.json --format json --output examples/sample_graph.json

# Export to Neo4j
python -m src.cli export --input data/graph.json --format neo4j \
  --neo4j-uri bolt://localhost:7687 --neo4j-user neo4j --neo4j-password password
```

See `docs/USAGE.md` and `docs/ARCHITECTURE.md` for details.
