from __future__ import annotations

import json
from typing import Any, Dict

import networkx as nx


def export_to_json(graph: nx.DiGraph, output_path: str) -> None:
    nodes = [{"id": n, **graph.nodes[n]} for n in graph.nodes]
    edges = [{"source": u, "target": v, **graph.edges[u, v]} for u, v in graph.edges]
    payload: Dict[str, Any] = {"nodes": nodes, "edges": edges}
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
