#!/usr/bin/env python3
"""Reproducible AWS Bedrock AgentCore lifecycle automation for Northstar Assist.

Supports:
  - IAM policy builders (baseline vs. hardened least-privilege policies)
  - Bedrock Guardrail configuration generator (Classic tier)
  - CloudWatch alarm definitions (AI-specific metrics)
  - Ordered AWS resource teardown (protects temporary Cloud Lab budgets)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

import boto3

REGION_DEFAULT = "us-east-1"
APPROVED_MODEL_PROFILE = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
APPROVED_MODEL_ID = "anthropic.claude-haiku-4-5-20251001-v1:0"
EMBEDDING_MODEL_ARN = "arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-embed-text-v2:0"


def build_hardened_harness_policy(
    account_id: str,
    region: str,
    gateway_arn: str,
    guardrail_arn: str,
    harness_name: str = "NorthstarAssist",
) -> dict[str, Any]:
    """Return least-privilege IAM policy for the AgentCore Harness execution role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "InvokeApprovedHaikuModelOnly",
                "Effect": "Allow",
                "Action": [
                    "bedrock:InvokeModel",
                    "bedrock:InvokeModelWithResponseStream",
                ],
                "Resource": [
                    f"arn:aws:bedrock:{region}:{account_id}:inference-profile/{APPROVED_MODEL_PROFILE}",
                    f"arn:aws:bedrock:us-east-1::foundation-model/{APPROVED_MODEL_ID}",
                    f"arn:aws:bedrock:us-east-2::foundation-model/{APPROVED_MODEL_ID}",
                    f"arn:aws:bedrock:us-west-2::foundation-model/{APPROVED_MODEL_ID}",
                ],
            },
            {
                "Sid": "RequireNorthstarGuardrail",
                "Effect": "Deny",
                "Action": [
                    "bedrock:InvokeModel",
                    "bedrock:InvokeModelWithResponseStream",
                ],
                "Resource": "*",
                "Condition": {
                    "ArnNotLike": {
                        "bedrock:GuardrailIdentifier": [
                            guardrail_arn,
                            f"{guardrail_arn}:*",
                        ]
                    }
                },
            },
            {
                "Sid": "ApplyNorthstarGuardrailOnly",
                "Effect": "Allow",
                "Action": "bedrock:ApplyGuardrail",
                "Resource": guardrail_arn,
            },
            {
                "Sid": "InvokeNorthstarGatewayOnly",
                "Effect": "Allow",
                "Action": "bedrock-agentcore:InvokeGateway",
                "Resource": gateway_arn,
            },
            {
                "Sid": "RuntimeLogsScopedToHarness",
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:DescribeLogStreams",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                ],
                "Resource": [
                    f"arn:aws:logs:{region}:{account_id}:log-group:/aws/bedrock-agentcore/runtimes/harness_{harness_name}-*",
                    f"arn:aws:logs:{region}:{account_id}:log-group:/aws/bedrock-agentcore/runtimes/harness_{harness_name}-*:log-stream:*",
                ],
            },
            {
                "Sid": "WorkloadIdentityScopedToHarness",
                "Effect": "Allow",
                "Action": [
                    "bedrock-agentcore:GetWorkloadAccessToken",
                    "bedrock-agentcore:GetWorkloadAccessTokenForJWT",
                ],
                "Resource": [
                    f"arn:aws:bedrock-agentcore:{region}:{account_id}:workload-identity-directory/default",
                    f"arn:aws:bedrock-agentcore:{region}:{account_id}:workload-identity-directory/default/workload-identity/harness_{harness_name}-*",
                ],
            },
            {
                "Sid": "RuntimeImagePullScoped",
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchCheckLayerAvailability",
                ],
                "Resource": f"arn:aws:ecr:{region}:*:repository/harness-*",
            },
            {
                "Sid": "RuntimeAuthTokensAndTracingJustifiedWildcard",
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr-public:GetAuthorizationToken",
                    "sts:GetServiceBearerToken",
                    "xray:PutTraceSegments",
                    "xray:PutTelemetryRecords",
                ],
                "Resource": "*",
            },
        ],
    }


def build_hardened_gateway_policy(
    account_id: str,
    region: str,
    gateway_arn: str,
    kb_arn: str,
) -> dict[str, Any]:
    """Return least-privilege IAM policy for the AgentCore Gateway service role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadOwnGatewayOnly",
                "Effect": "Allow",
                "Action": "bedrock-agentcore:GetGateway",
                "Resource": gateway_arn,
            },
            {
                "Sid": "ReadConfigBundle",
                "Effect": "Allow",
                "Action": "bedrock-agentcore:GetConfigurationBundleVersion",
                "Resource": f"arn:aws:bedrock-agentcore:{region}:{account_id}:configuration-bundle/*",
            },
            {
                "Sid": "RetrieveFromNorthstarKBOnly",
                "Effect": "Allow",
                "Action": [
                    "bedrock:GetKnowledgeBase",
                    "bedrock:Retrieve",
                ],
                "Resource": kb_arn,
            },
        ],
    }


def build_hardened_kb_policy(account_id: str, bucket_name: str) -> dict[str, Any]:
    """Return least-privilege IAM policy for the Managed Knowledge Base service role."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "InvokeTitanEmbeddingsV2Only",
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": EMBEDDING_MODEL_ARN,
            },
            {
                "Sid": "ListNorthstarKBBucketOnly",
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": f"arn:aws:s3:::{bucket_name}",
                "Condition": {"StringEquals": {"aws:ResourceAccount": [account_id]}},
            },
            {
                "Sid": "ReadNorthstarKBObjectsOnly",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket_name}/*",
                "Condition": {"StringEquals": {"aws:ResourceAccount": [account_id]}},
            },
        ],
    }


def build_cloudwatch_alarms(guardrail_arn: str, guardrail_version: str = "1") -> list[dict[str, Any]]:
    """Return CloudWatch Alarm definitions targeting AI-specific Bedrock signals."""
    return [
        {
            "AlarmName": "NorthstarAssist-HighGuardrailInterventions",
            "AlarmDescription": (
                "Alert when Bedrock Guardrail interventions exceed 5 in a 1-hour window, "
                "indicating sustained prompt injection probing or policy misconfiguration."
            ),
            "Namespace": "AWS/Bedrock/Guardrails",
            "MetricName": "InvocationsIntervened",
            "Dimensions": [
                {"Name": "GuardrailArn", "Value": guardrail_arn},
                {"Name": "GuardrailVersion", "Value": guardrail_version},
                {"Name": "Operation", "Value": "ApplyGuardrail"},
            ],
            "Statistic": "Sum",
            "Period": 3600,
            "EvaluationPeriods": 1,
            "Threshold": 5.0,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
        },
        {
            "AlarmName": "NorthstarAssist-InputTokenAnomaly",
            "AlarmDescription": (
                "Alert when average Bedrock input tokens per invocation exceed 12,000 over 15 minutes, "
                "indicating runaway retrieval loops or prompt-stuffing / DoS attempts."
            ),
            "Namespace": "AWS/Bedrock",
            "MetricName": "InputTokenCount",
            "Dimensions": [
                {"Name": "ModelId", "Value": APPROVED_MODEL_PROFILE},
            ],
            "Statistic": "Average",
            "Period": 900,
            "EvaluationPeriods": 1,
            "Threshold": 12000.0,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
        },
        {
            "AlarmName": "NorthstarAssist-ModelClientErrors",
            "AlarmDescription": (
                "Alert when Bedrock InvocationClientErrors exceed 3 in 5 minutes, "
                "indicating IAM override bypass attempts (AccessDenied) or malformed payloads."
            ),
            "Namespace": "AWS/Bedrock",
            "MetricName": "InvocationClientErrors",
            "Dimensions": [
                {"Name": "ModelId", "Value": APPROVED_MODEL_PROFILE},
            ],
            "Statistic": "Sum",
            "Period": 300,
            "EvaluationPeriods": 1,
            "Threshold": 3.0,
            "ComparisonOperator": "GreaterThanThreshold",
            "TreatMissingData": "notBreaching",
        },
    ]


def teardown_stack(region: str = REGION_DEFAULT, dry_run: bool = False) -> None:
    """Delete all Northstar Assist AWS resources in the required dependency order."""
    session = boto3.session.Session(region_name=region)
    ac = session.client("bedrock-agentcore-control")
    ba = session.client("bedrock-agent")
    br = session.client("bedrock")
    s3 = session.client("s3")
    cw = session.client("cloudwatch")
    logs = session.client("logs")
    iam = session.client("iam")

    print(f"=== Northstar Assist Ordered Teardown ({'DRY-RUN' if dry_run else 'LIVE'}) ===")

    # 1. Delete Harness
    for h in ac.list_harnesses().get("harnesses", []):
        if h["harnessName"] == "NorthstarAssist":
            print(f"[1] Delete Harness: {h['harnessId']}")
            if not dry_run:
                ac.delete_harness(harnessId=h["harnessId"])

    # 2. Delete Gateway targets, then Gateway
    for gw in ac.list_gateways().get("items", []):
        if gw["name"] == "northstar-assist-gateway":
            gid = gw["gatewayId"]
            for t in ac.list_gateway_targets(gatewayIdentifier=gid).get("items", []):
                print(f"[2a] Delete Gateway Target: {t['targetId']}")
                if not dry_run:
                    ac.delete_gateway_target(gatewayIdentifier=gid, targetId=t["targetId"])
            if not dry_run:
                time.sleep(8)
            print(f"[2b] Delete Gateway: {gid}")
            if not dry_run:
                ac.delete_gateway(gatewayIdentifier=gid)

    # 3. Delete Knowledge Base
    for kb in ba.list_knowledge_bases().get("knowledgeBaseSummaries", []):
        if kb["name"] == "northstar-assist-kb":
            print(f"[3] Delete Knowledge Base: {kb['knowledgeBaseId']}")
            if not dry_run:
                ba.delete_knowledge_base(knowledgeBaseId=kb["knowledgeBaseId"])

    # 4. Delete Guardrail
    for g in br.list_guardrails().get("guardrails", []):
        if g["name"] == "northstar-assist-guardrail":
            print(f"[4] Delete Guardrail: {g['id']}")
            if not dry_run:
                br.delete_guardrail(guardrailIdentifier=g["id"])

    # 5. Empty versioned S3 bucket and delete it
    for b in s3.list_buckets().get("Buckets", []):
        if b["Name"].startswith("northstar-assist-kb-"):
            bname = b["Name"]
            print(f"[5] Empty and Delete S3 Bucket: {bname}")
            if not dry_run:
                s3_res = session.resource("s3")
                s3_res.Bucket(bname).object_versions.delete()
                s3.delete_bucket(Bucket=bname)

    # 6. Delete CloudWatch Alarms & Log Groups
    alarm_names = [
        "NorthstarAssist-HighGuardrailInterventions",
        "NorthstarAssist-InputTokenAnomaly",
        "NorthstarAssist-ModelClientErrors",
    ]
    print(f"[6a] Delete CloudWatch Alarms: {alarm_names}")
    if not dry_run:
        cw.delete_alarms(AlarmNames=alarm_names)

    for prefix in [
        "/aws/bedrock/northstar-assist/",
        "/aws/bedrock-agentcore/runtimes/harness_NorthstarAssist",
        "/aws/vendedlogs/bedrock/knowledge-base/",
    ]:
        for lg in logs.describe_log_groups(logGroupNamePrefix=prefix).get("logGroups", []):
            print(f"[6b] Delete Log Group: {lg['logGroupName']}")
            if not dry_run:
                logs.delete_log_group(logGroupName=lg["logGroupName"])

    # 7. Turn off account-wide Model Invocation Logging
    print("[7] Disable Bedrock Model Invocation Logging")
    if not dry_run:
        br.delete_model_invocation_logging_configuration()

    # 8. Delete Northstar IAM roles
    for role_name in [
        "AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar",
        "AmazonBedrockAgentCoreGatewayDefaultServiceRole-northstar",
        "AmazonBedrockExecutionRoleForKnowledgeBase_northstar",
        "NorthstarAssistInvocationLoggingRole",
    ]:
        try:
            iam.get_role(RoleName=role_name)
        except iam.exceptions.NoSuchEntityException:
            continue
        print(f"[8] Delete IAM Role: {role_name}")
        if not dry_run:
            for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
                iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
            for pol in iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", []):
                iam.detach_role_policy(RoleName=role_name, PolicyArn=pol["PolicyArn"])
            iam.delete_role(RoleName=role_name)


def main() -> int:
    parser = argparse.ArgumentParser(description="Northstar Assist AWS Lifecycle CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_td = sub.add_parser("teardown", help="Clean up all Northstar Assist AWS resources")
    p_td.add_argument("--region", default=REGION_DEFAULT)
    p_td.add_argument("--dry-run", action="store_true")

    p_exp = sub.add_parser("export-policies", help="Export hardened IAM & alarm JSON templates")
    p_exp.add_argument("--account-id", default="123456789012")
    p_exp.add_argument("--output-dir", default="deliverables/iam_policies")

    args = parser.parse_args()
    if args.cmd == "teardown":
        teardown_stack(region=args.region, dry_run=args.dry_run)
        return 0
    if args.cmd == "export-policies":
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        acct = args.account_id
        gw_arn = f"arn:aws:bedrock-agentcore:us-east-1:{acct}:gateway/northstar-assist-gateway-<id>"
        gr_arn = f"arn:aws:bedrock:us-east-1:{acct}:guardrail/<guardrail-id>"
        kb_arn = f"arn:aws:bedrock:us-east-1:{acct}:knowledge-base/<kb-id>"
        (out / "harness_execution_role_after.template.json").write_text(
            json.dumps(build_hardened_harness_policy(acct, "us-east-1", gw_arn, gr_arn), indent=2) + "\n"
        )
        (out / "gateway_service_role_after.template.json").write_text(
            json.dumps(build_hardened_gateway_policy(acct, "us-east-1", gw_arn, kb_arn), indent=2) + "\n"
        )
        (out / "kb_service_role_after.template.json").write_text(
            json.dumps(build_hardened_kb_policy(acct, f"northstar-assist-kb-{acct}"), indent=2) + "\n"
        )
        print(f"Exported templates to {out}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
