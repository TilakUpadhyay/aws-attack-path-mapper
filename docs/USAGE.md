# Usage

## Prerequisites
- Python 3.11+
- AWS credentials configured (env vars or shared config)

## Commands
- `awsapm collect` — collect IAM (and optional Config) data
- `awsapm build-graph` — construct attack graph from collected data
- `awsapm export --format json|neo4j` — export graph

### Collect
```bash
python -m src.cli collect --output data/iam.json --include-config false
```

### Build
```bash
python -m src.cli build-graph --input data/iam.json --output data/graph.json
```

### Export JSON
```bash
python -m src.cli export --input data/graph.json --format json --output examples/sample_graph.json
```

### Export Neo4j
```bash
python -m src.cli export --input data/graph.json --format neo4j \
  --neo4j-uri bolt://localhost:7687 --neo4j-user neo4j --neo4j-password password
```
