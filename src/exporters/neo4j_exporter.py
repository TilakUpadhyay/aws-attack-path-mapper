from __future__ import annotations

from typing import Dict

import networkx as nx
from neo4j import GraphDatabase


def export_to_neo4j(graph: nx.DiGraph, uri: str, user: str, password: str) -> None:
    driver = GraphDatabase.driver(uri, auth=(user, password))
    with driver.session() as session:
        session.run("MATCH (n) DETACH DELETE n")
        # Create nodes
        for node_id in graph.nodes:
            props = {k: v for k, v in graph.nodes[node_id].items()}
            props["id"] = node_id
            labels = ":" + graph.nodes[node_id].get("type", "Node").capitalize()
            cypher = f"CREATE (n{labels} $props)"
            session.run(cypher, props=props)
        # Create relationships
        for u, v in graph.edges:
            rel_type = graph.edges[u, v].get("type", "RELATES_TO").upper()
            session.run(
                "MATCH (a {id: $u}), (b {id: $v}) CREATE (a)-[r:%s]->(b) RETURN r" % rel_type,
                {"u": u, "v": v},
            )
    driver.close()
