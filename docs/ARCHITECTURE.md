# Architecture

## Components
- Collector (`src/collector.py`): Uses boto3 to enumerate IAM entities and trust relationships. Optionally queries AWS Config for enrichment.
- Graph Builder (`src/graph_builder.py`): Creates a NetworkX directed graph. Nodes: users, roles, policies, services. Edges: trust, permissions, assume-role paths.
- Exporters (`src/exporters`): JSON exporter and Neo4j exporter (Cypher via Neo4j driver).
- CLI (`src/cli.py`): Orchestrates collect → build → export.

## Data Flow
1. Collector outputs a JSON blob of IAM entities and relationships.
2. Graph builder consumes the JSON and outputs a serialized graph (nodes + edges).
3. Exporters transform the graph into desired targets (JSON or Neo4j).

## Escalation Heuristics
- Admin detection: policies that Allow `*:*` or attach AWS managed `AdministratorAccess`.
- AssumeRole chains: user → role via `sts:AssumeRole` when trust policy allows principal.
- Permission edges: policy → action → resource simplified into edges enabling traversals.
