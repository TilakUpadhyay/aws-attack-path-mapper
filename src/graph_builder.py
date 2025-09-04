from __future__ import annotations

import json
from typing import Any, Dict, List, Tuple

import networkx as nx


NODE_TYPE = "type"
EDGE_TYPE = "type"


class GraphBuilder:
    def __init__(self) -> None:
        self.graph = nx.DiGraph()

    def build_from_collection(self, data: Dict[str, Any]) -> nx.DiGraph:
        for user in data.get("users", []):
            self.graph.add_node(f"user:{user['UserName']}", **{NODE_TYPE: "user", "Arn": user.get("Arn")})

        policies_docs: Dict[str, Dict[str, Any]] = {}
        for pol in data.get("policies", []):
            pid = f"policy:{pol['Arn']}"
            policies_docs[pid] = pol.get("Document", {})
            self.graph.add_node(pid, **{NODE_TYPE: "policy", "PolicyName": pol.get("PolicyName")})

        for role in data.get("roles", []):
            role_id = f"role:{role['RoleName']}"
            self.graph.add_node(role_id, **{NODE_TYPE: "role", "Arn": role.get("Arn")})

            assume_doc = role.get("AssumeRolePolicyDocument") or {}
            for principal in _extract_principals_from_assume_role(assume_doc):
                self.graph.add_node(principal, **{NODE_TYPE: _infer_principal_type(principal)})
                self.graph.add_edge(principal, role_id, **{EDGE_TYPE: "assume_role"})

            for ap in role.get("AttachedPolicies", []):
                pid = f"policy:{ap['PolicyArn']}"
                self.graph.add_node(pid, **{NODE_TYPE: "policy", "PolicyName": ap.get("PolicyName")})
                self.graph.add_edge(role_id, pid, **{EDGE_TYPE: "attached"})

            for inline in role.get("InlinePolicies", []):
                pid = f"policy:inline:{role['RoleName']}:{inline['PolicyName']}"
                policies_docs[pid] = inline.get("Document", {})
                self.graph.add_node(pid, **{NODE_TYPE: "policy", "PolicyName": inline.get("PolicyName")})
                self.graph.add_edge(role_id, pid, **{EDGE_TYPE: "inline"})

        # Add coarse permission edges from policies
        for pid, doc in policies_docs.items():
            actions_resources = _extract_actions_resources(doc)
            for action, resource in actions_resources:
                action_node = f"action:{action}"
                self.graph.add_node(action_node, **{NODE_TYPE: "action"})
                self.graph.add_node(resource, **{NODE_TYPE: "resource"})
                self.graph.add_edge(pid, action_node, **{EDGE_TYPE: "allows"})
                self.graph.add_edge(action_node, resource, **{EDGE_TYPE: "targets"})

        return self.graph

    def find_escalation_paths(self, source_user: str) -> List[List[str]]:
        user_node = f"user:{source_user}" if not source_user.startswith("user:") else source_user
        if user_node not in self.graph:
            return []

        admin_roles = [n for n in self.graph.nodes if self.graph.nodes[n].get(NODE_TYPE) == "role" and _is_admin(self.graph, n)]
        paths: List[List[str]] = []
        for role in admin_roles:
            try:
                for path in nx.all_simple_paths(self.graph, source=user_node, target=role, cutoff=6):
                    paths.append(path)
            except nx.NetworkXNoPath:
                continue
        return paths

    @staticmethod
    def to_json(graph: nx.DiGraph) -> str:
        nodes = [{"id": n, **graph.nodes[n]} for n in graph.nodes]
        edges = [{"source": u, "target": v, **graph.edges[u, v]} for u, v in graph.edges]
        return json.dumps({"nodes": nodes, "edges": edges}, indent=2)


def _extract_principals_from_assume_role(doc: Dict[str, Any]) -> List[str]:
    principals: List[str] = []
    for stmt in doc.get("Statement", []) if isinstance(doc.get("Statement", []), list) else [doc.get("Statement", {})]:
        principal = stmt.get("Principal", {}) or {}
        for k, v in principal.items():
            if isinstance(v, list):
                for item in v:
                    principals.append(_normalize_principal(k, item))
            elif isinstance(v, str):
                principals.append(_normalize_principal(k, v))
    return principals


def _normalize_principal(kind: str, value: str) -> str:
    if kind.lower() == "aws":
        if ":user/" in value:
            return f"user:{value.split('/')[-1]}"
        if ":role/" in value:
            return f"role:{value.split('/')[-1]}"
        return f"aws:{value}"
    if kind.lower() == "service":
        return f"service:{value}"
    return f"principal:{kind}:{value}"


def _infer_principal_type(identifier: str) -> str:
    if identifier.startswith("user:"):
        return "user"
    if identifier.startswith("role:"):
        return "role"
    if identifier.startswith("service:"):
        return "service"
    return "principal"


def _extract_actions_resources(policy_doc: Dict[str, Any]) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    statements = policy_doc.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        resources = stmt.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        for a in actions:
            for r in resources:
                pairs.append((a, f"resource:{r}"))
    return pairs


def _is_admin(graph: nx.DiGraph, role_node: str) -> bool:
    # Heuristics: attached inline/managed policies allow *:* or AdministratorAccess
    for _, policy in graph.out_edges(role_node):
        # Edges to policies; check downstream action nodes
        for _, action in graph.out_edges(policy):
            if action.startswith("action:"):
                action_name = action.split(":", 1)[1]
                if action_name == "*" or action_name == "*:*" or action_name == "*:*":
                    return True
        # Policy node attributes may include PolicyName
        pol_name = graph.nodes[policy].get("PolicyName", "")
        if pol_name == "AdministratorAccess":
            return True
    return False
