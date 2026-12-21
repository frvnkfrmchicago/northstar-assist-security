#!/usr/bin/env python3
"""Apply Task 4 (IAM Least Privilege), Task 5 (Guardrail Attachment), and Task 6 (CloudWatch Alarms) live."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import boto3

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from northstar_lifecycle import (  # noqa: E402
    build_cloudwatch_alarms,
    build_hardened_gateway_policy,
    build_hardened_harness_policy,
    build_hardened_kb_policy,
)

STATE_PATH = Path(
    "/Users/franklawrencejr./.gemini/antigravity/brain/6db540c0-05f1-41a0-9f5f-d4624b749cf8/scratch/live_state.json"
)
IAM_OUT = REPO_ROOT / "deliverables" / "iam_policies"
MON_OUT = REPO_ROOT / "deliverables" / "monitoring"


def snapshot_role_policies(iam, role_name: str) -> dict:
    pols = {}
    for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        pols[pname] = iam.get_role_policy(RoleName=role_name, PolicyName=pname)["PolicyDocument"]
    return pols


def main() -> int:
    IAM_OUT.mkdir(parents=True, exist_ok=True)
    MON_OUT.mkdir(parents=True, exist_ok=True)

    s = boto3.session.Session(profile_name="default", region_name="us-east-1")
    acct = s.client("sts").get_caller_identity()["Account"]
    iam = s.client("iam")
    ac = s.client("bedrock-agentcore-control")
    ba = s.client("bedrock-agent")
    br = s.client("bedrock")
    cw = s.client("cloudwatch")

    # Discover live AWS resource IDs directly (zero dependency on local scratch files)
    h_item = next(h for h in ac.list_harnesses()["harnesses"] if h["harnessName"] == "NorthstarAssist")
    hid = h_item["harnessId"]
    gw_item = next(g for g in ac.list_gateways()["items"] if g["name"] == "northstar-assist-gateway")
    gw_arn = ac.get_gateway(gatewayIdentifier=gw_item["gatewayId"])["gatewayArn"]
    kb_item = next(k for k in ba.list_knowledge_bases()["knowledgeBaseSummaries"] if k["name"] == "northstar-assist-kb")
    kb_arn = ba.get_knowledge_base(knowledgeBaseId=kb_item["knowledgeBaseId"])["knowledgeBase"]["knowledgeBaseArn"]
    gr_item = next(g for g in br.list_guardrails()["guardrails"] if g["name"] == "northstar-assist-guardrail")
    guardrail_arn = gr_item["arn"]
    guardrail_ver = "1"
    bucket = f"northstar-assist-kb-{acct}"

    h_role = "AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar"
    gw_role = "AmazonBedrockAgentCoreGatewayDefaultServiceRole-northstar"
    kb_role = "AmazonBedrockExecutionRoleForKnowledgeBase_northstar"

    # 1. Capture live BEFORE snapshots from AWS IAM
    h_before = snapshot_role_policies(iam, h_role)
    gw_before = snapshot_role_policies(iam, gw_role)
    kb_before = snapshot_role_policies(iam, kb_role)

    (IAM_OUT / "harness_execution_role_before.json").write_text(
        json.dumps(next(iter(h_before.values())), indent=2) + "\n", encoding="utf-8"
    )
    (IAM_OUT / "gateway_service_role_before.json").write_text(
        json.dumps(next(iter(gw_before.values())), indent=2) + "\n", encoding="utf-8"
    )
    (IAM_OUT / "kb_service_role_before.json").write_text(
        json.dumps(next(iter(kb_before.values())), indent=2) + "\n", encoding="utf-8"
    )
    print("Captured live BEFORE IAM policies from AWS.")

    # 2. Apply hardened least-privilege policies
    h_after = build_hardened_harness_policy(acct, "us-east-1", gw_arn, guardrail_arn)
    gw_after = build_hardened_gateway_policy(acct, "us-east-1", gw_arn, kb_arn)
    kb_after = build_hardened_kb_policy(acct, bucket)

    # Harness: put hardened inline policy, remove overly-broad baseline policy
    iam.put_role_policy(
        RoleName=h_role,
        PolicyName="NorthstarHarnessLeastPrivilegePolicy",
        PolicyDocument=json.dumps(h_after),
    )
    for old in list(h_before.keys()):
        if old != "NorthstarHarnessLeastPrivilegePolicy":
            iam.delete_role_policy(RoleName=h_role, PolicyName=old)

    # Gateway: put hardened inline policy, remove overly-broad baseline policy
    iam.put_role_policy(
        RoleName=gw_role,
        PolicyName="NorthstarGatewayLeastPrivilegePolicy",
        PolicyDocument=json.dumps(gw_after),
    )
    for old in list(gw_before.keys()):
        if old != "NorthstarGatewayLeastPrivilegePolicy":
            iam.delete_role_policy(RoleName=gw_role, PolicyName=old)

    # KB: put hardened inline policy, remove overly-broad baseline policy
    iam.put_role_policy(
        RoleName=kb_role,
        PolicyName="NorthstarKBLeastPrivilegePolicy",
        PolicyDocument=json.dumps(kb_after),
    )
    for old in list(kb_before.keys()):
        if old != "NorthstarKBLeastPrivilegePolicy":
            iam.delete_role_policy(RoleName=kb_role, PolicyName=old)

    # Verify & save live AFTER policies directly from AWS IAM
    h_after_live = iam.get_role_policy(RoleName=h_role, PolicyName="NorthstarHarnessLeastPrivilegePolicy")["PolicyDocument"]
    gw_after_live = iam.get_role_policy(RoleName=gw_role, PolicyName="NorthstarGatewayLeastPrivilegePolicy")["PolicyDocument"]
    kb_after_live = iam.get_role_policy(RoleName=kb_role, PolicyName="NorthstarKBLeastPrivilegePolicy")["PolicyDocument"]

    (IAM_OUT / "harness_execution_role_after.json").write_text(
        json.dumps(h_after_live, indent=2) + "\n", encoding="utf-8"
    )
    (IAM_OUT / "gateway_service_role_after.json").write_text(
        json.dumps(gw_after_live, indent=2) + "\n", encoding="utf-8"
    )
    (IAM_OUT / "kb_service_role_after.json").write_text(
        json.dumps(kb_after_live, indent=2) + "\n", encoding="utf-8"
    )
    print("Applied and verified live AFTER least-privilege IAM policies.")

    # 3. Attach Bedrock Guardrail Version 1 to NorthstarAssist Harness
    h_cur = ac.get_harness(harnessId=hid)["harness"]
    new_model = {
        "bedrockModelConfig": {
            "modelId": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
            "apiFormat": "converse_stream",
            "additionalParams": {
                "guardrailConfig": {
                    "guardrailIdentifier": guardrail_arn,
                    "guardrailVersion": guardrail_ver,
                    "trace": "enabled",
                }
            },
        }
    }
    ac.update_harness(
        harnessId=hid,
        executionRoleArn=h_cur["executionRoleArn"],
        model=new_model,
        systemPrompt=h_cur["systemPrompt"],
        tools=h_cur["tools"],
        memory={"optionalValue": {"disabled": {}}},
    )
    print("Attached guardrailConfig v1 to NorthstarAssist harness. Waiting for READY...")

    for i in range(60):
        h = ac.get_harness(harnessId=hid)["harness"]
        eps = ac.list_harness_endpoints(harnessId=hid).get("endpoints", [])
        ep = eps[0] if eps else {}
        st = h["status"]
        ep_st = ep.get("status")
        live_v = ep.get("liveVersion")
        print(f"Harness update [{i}]: status={st} ver={h['harnessVersion']} | ep={ep_st} live={live_v}")
        if st in ("ACTIVE", "READY") and ep_st in ("ACTIVE", "READY") and live_v == h["harnessVersion"]:
            break
        if "FAIL" in st or "FAIL" in str(ep_st):
            print("Harness update FAILED:", h, ep)
            return 1
        time.sleep(8)

    # 4. Create 3 CloudWatch Alarms (Stand-Out Deliverable!)
    alarms = build_cloudwatch_alarms(guardrail_arn, guardrail_ver)
    for alarm in alarms:
        cw.put_metric_alarm(**alarm)
        print("Created CloudWatch Alarm:", alarm["AlarmName"])

    live_alarms = cw.describe_alarms(AlarmNames=[a["AlarmName"] for a in alarms])["MetricAlarms"]
    (MON_OUT / "cloudwatch_alarms.json").write_text(
        json.dumps(live_alarms, indent=2, default=str) + "\n", encoding="utf-8"
    )
    print(f"Exported {len(live_alarms)} live CloudWatch alarms -> {MON_OUT / 'cloudwatch_alarms.json'}")

    print("Waiting 45s for IAM policy propagation before OWASP validation suite...")
    time.sleep(45)
    print("HARDENING COMPLETE!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
