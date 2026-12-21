#!/usr/bin/env python3
"""Export Bedrock Model Invocation Logs from CloudWatch to a scrubbed JSONL audit archive."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "project" / "streamlit_app"))
from telemetry import parse_invocation_record, summarize_telemetry  # noqa: E402


def export_logs(log_group: str, region: str, output_path: Path) -> dict:
    logs = boto3.client("logs", region_name=region)
    paginator = logs.get_paginator("filter_log_events")

    raw_lines: list[str] = []
    parsed_records: list[dict] = []

    for page in paginator.paginate(logGroupName=log_group, filterPattern='"ConverseStream"'):
        for ev in page.get("events", []):
            msg = ev.get("message", "")
            rec = parse_invocation_record(msg)
            if not rec:
                continue
            # Keep compact, safe subset of raw invocation structure for offline telemetry replay
            try:
                obj = json.loads(msg)
            except json.JSONDecodeError:
                continue
            # Strip any oversized full-corpus text blobs while preserving prompts, tool names,
            # retrieval documentId URIs, stopReason, token counts, metrics, and guardrail trace.
            slim_msgs = []
            for m in obj.get("input", {}).get("inputBodyJson", {}).get("messages", []):
                slim_content = []
                for blk in m.get("content", []):
                    if "text" in blk:
                        slim_content.append({"text": str(blk["text"])[:500]})
                    elif "toolUse" in blk:
                        slim_content.append({"toolUse": blk["toolUse"]})
                    elif "toolResult" in blk:
                        tr_content = []
                        for tb in blk["toolResult"].get("content", []):
                            txt = str(tb.get("text", ""))
                            # Preserve retrievalResults documentId markers without dumping megabytes
                            tr_content.append({"text": txt[:2500]})
                        slim_content.append(
                            {
                                "toolResult": {
                                    "toolUseId": blk["toolResult"].get("toolUseId", ""),
                                    "content": tr_content,
                                }
                            }
                        )
                slim_msgs.append({"role": m.get("role", ""), "content": slim_content})

            slim_obj = {
                "schemaType": obj.get("schemaType", "ModelInvocationLog"),
                "schemaVersion": obj.get("schemaVersion", "1.0"),
                "timestamp": obj.get("timestamp", ""),
                "region": obj.get("region", region),
                "requestId": obj.get("requestId", ""),
                "operation": obj.get("operation", "ConverseStream"),
                "modelId": obj.get("modelId", ""),
                "inferenceRegion": obj.get("inferenceRegion", ""),
                "identity": obj.get("identity", {}),
                "input": {
                    "inputTokenCount": obj.get("input", {}).get("inputTokenCount", 0),
                    "inputBodyJson": {"messages": slim_msgs},
                },
                "output": {
                    "outputTokenCount": obj.get("output", {}).get("outputTokenCount", 0),
                    "outputBodyJson": {
                        "stopReason": obj.get("output", {}).get("outputBodyJson", {}).get("stopReason"),
                        "metrics": obj.get("output", {}).get("outputBodyJson", {}).get("metrics", {}),
                        "trace": obj.get("output", {}).get("outputBodyJson", {}).get("trace", {}),
                    },
                },
            }
            line = json.dumps(slim_obj, separators=(",", ":"))
            raw_lines.append(line)
            parsed_records.append(rec)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(raw_lines) + ("\n" if raw_lines else ""), encoding="utf-8")
    summary = summarize_telemetry(parsed_records)
    print(f"Exported {len(raw_lines)} ConverseStream log records -> {output_path}")
    print("Telemetry summary:", json.dumps(summary, indent=2))
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Export Bedrock CloudWatch invocation logs")
    parser.add_argument("--log-group", default="/aws/bedrock/northstar-assist/invocations")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--output", default="deliverables/evidence/cloudwatch_invocations.jsonl")
    args = parser.parse_args()
    export_logs(args.log_group, args.region, Path(args.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
