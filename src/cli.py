from __future__ import annotations

import json
from pathlib import Path

import click
import networkx as nx

from .collector import Collector
from .graph_builder import GraphBuilder
from .exporters.json_exporter import export_to_json as json_export
from .exporters.neo4j_exporter import export_to_neo4j as neo4j_export


@click.group(name="awsapm")
def cli() -> None:
    """AWS Attack Path Mapper CLI"""


@cli.command()
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option("--include-config", type=bool, default=False, show_default=True)
def collect(output: Path, include_config: bool) -> None:
    """Collect IAM (and optional Config) data."""
    c = Collector()
    data = c.collect(include_config=include_config)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, indent=2), encoding="utf-8")
    click.echo(f"Wrote collection to {output}")


@cli.command("build-graph")
@click.option("--input", "input_path", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path), required=True)
def build_graph(input_path: Path, output: Path) -> None:
    """Build attack graph from collected data."""
    data = json.loads(Path(input_path).read_text(encoding="utf-8"))
    gb = GraphBuilder()
    graph = gb.build_from_collection(data)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(GraphBuilder.to_json(graph), encoding="utf-8")
    click.echo(f"Wrote graph to {output}")


@cli.command("export")
@click.option("--input", "input_path", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option("--format", "format_", type=click.Choice(["json", "neo4j"], case_sensitive=False), required=True)
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--neo4j-uri")
@click.option("--neo4j-user")
@click.option("--neo4j-password")
def export_cmd(input_path: Path, format_: str, output: Path | None, neo4j_uri: str | None, neo4j_user: str | None, neo4j_password: str | None) -> None:
    """Export graph to JSON or Neo4j."""
    data = json.loads(Path(input_path).read_text(encoding="utf-8"))
    # Accept either a collection blob (users/roles/policies) or a serialized graph (nodes/edges)
    if isinstance(data, dict) and "nodes" in data and "edges" in data:
        graph = nx.DiGraph()
        for node in data.get("nodes", []):
            node_id = node.get("id")
            attrs = {k: v for k, v in node.items() if k != "id"}
            if node_id is not None:
                graph.add_node(node_id, **attrs)
        for edge in data.get("edges", []):
            u = edge.get("source")
            v = edge.get("target")
            attrs = {k: v2 for k, v2 in edge.items() if k not in ("source", "target")}
            if u is not None and v is not None:
                graph.add_edge(u, v, **attrs)
    else:
        gb = GraphBuilder()
        graph = gb.build_from_collection(data)

    if format_.lower() == "json":
        if output is None:
            raise click.UsageError("--output is required for JSON export")
        output.parent.mkdir(parents=True, exist_ok=True)
        json_export(graph, str(output))
        click.echo(f"Exported JSON to {output}")
    else:
        if not all([neo4j_uri, neo4j_user, neo4j_password]):
            raise click.UsageError("--neo4j-uri, --neo4j-user, --neo4j-password are required for Neo4j export")
        neo4j_export(graph, neo4j_uri, neo4j_user, neo4j_password)
        click.echo("Exported graph to Neo4j")


if __name__ == "__main__":
    cli()
