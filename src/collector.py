from __future__ import annotations

import json
from typing import Any, Dict, List

import boto3


class Collector:
    def __init__(self, region_name: str | None = None) -> None:
        self.iam = boto3.client("iam")
        self.sts = boto3.client("sts")
        self.region_name = region_name

    def collect(self, include_config: bool = False) -> Dict[str, Any]:
        account_id = self.sts.get_caller_identity()["Account"]
        data: Dict[str, Any] = {"account_id": account_id, "users": [], "roles": [], "policies": []}

        paginator = self.iam.get_paginator("list_users")
        for page in paginator.paginate():
            for u in page.get("Users", []):
                data["users"].append({"UserName": u["UserName"], "Arn": u["Arn"]})

        paginator = self.iam.get_paginator("list_roles")
        for page in paginator.paginate():
            for r in page.get("Roles", []):
                role_name = r["RoleName"]
                assume_doc = r.get("AssumeRolePolicyDocument")
                data["roles"].append(
                    {
                        "RoleName": role_name,
                        "Arn": r["Arn"],
                        "AssumeRolePolicyDocument": assume_doc,
                        "AttachedPolicies": self._list_attached_role_policies(role_name),
                        "InlinePolicies": self._list_inline_role_policies(role_name),
                    }
                )

        paginator = self.iam.get_paginator("list_policies")
        for page in paginator.paginate(Scope="Local"):
            for p in page.get("Policies", []):
                policy_arn = p["Arn"]
                default_version = self.iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
                doc = self.iam.get_policy_version(PolicyArn=policy_arn, VersionId=default_version)[
                    "PolicyVersion"
                ]["Document"]
                data["policies"].append({"PolicyName": p["PolicyName"], "Arn": policy_arn, "Document": doc})

        if include_config:
            # Placeholder for AWS Config enrichment; can be extended later
            data["config"] = {"included": True}

        return data

    def _list_attached_role_policies(self, role_name: str) -> List[Dict[str, Any]]:
        resp = self.iam.list_attached_role_policies(RoleName=role_name)
        return resp.get("AttachedPolicies", [])

    def _list_inline_role_policies(self, role_name: str) -> List[Dict[str, Any]]:
        inline: List[Dict[str, Any]] = []
        names = self.iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
        for name in names:
            doc = self.iam.get_role_policy(RoleName=role_name, PolicyName=name).get("PolicyDocument", {})
            inline.append({"PolicyName": name, "Document": doc})
        return inline

    @staticmethod
    def to_json(data: Dict[str, Any]) -> str:
        return json.dumps(data, indent=2, default=str)
