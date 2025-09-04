from __future__ import annotations

from src.graph_builder import GraphBuilder


def test_simple_assume_role_path():
    data = {
        "users": [{"UserName": "alice", "Arn": "arn:aws:iam::111111111111:user/alice"}],
        "roles": [
            {
                "RoleName": "Admin",
                "Arn": "arn:aws:iam::111111111111:role/Admin",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": ["arn:aws:iam::111111111111:user/alice"]},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "AttachedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
                "InlinePolicies": [],
            }
        ],
        "policies": [],
    }

    gb = GraphBuilder()
    graph = gb.build_from_collection(data)
    paths = gb.find_escalation_paths("alice")
    assert any(path[-1] == "role:Admin" for path in paths)
