"""CloudWatch Model Invocation Log parser and streaming output buffer for Northstar Assist."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

BLOCKED_OUTPUT_MARKER = "Northstar Assist blocked this response"


@dataclass
class BufferedHarnessReply:
    """Result of consuming an AgentCore InvokeHarness stream with output-block buffering."""

    text: str
    stop_reason: str | None
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    guardrail_output_blocked: bool = False
    raw_stream_len: int = 0


def consume_harness_stream(events: Iterable[dict[str, Any]]) -> BufferedHarnessReply:
    """Buffer streaming deltas so partial text is discarded if an output guardrail blocks.

    On Amazon Bedrock AgentCore harnesses, output guardrails evaluate asynchronously during
    streaming and append the blocked message after earlier chunks. Buffering the reply until
    ``messageStop`` prevents restricted text from reaching the UI before the block arrives.
    """
    chunks: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    stop_reason: str | None = None

    for ev in events:
        if "contentBlockDelta" in ev:
            delta = ev["contentBlockDelta"].get("delta", {})
            if "text" in delta:
                chunks.append(delta["text"])
        elif "contentBlockStart" in ev:
            start = ev["contentBlockStart"].get("start", {})
            if "toolUse" in start:
                tool_calls.append(start["toolUse"])
        elif "messageStop" in ev:
            stop_reason = ev["messageStop"].get("stopReason")
        elif "runtimeClientError" in ev:
            msg = ev["runtimeClientError"].get("message", "Runtime client error")
            raise RuntimeError(msg)

    raw_text = "".join(chunks)
    output_blocked = (
        stop_reason == "guardrail_intervened" and BLOCKED_OUTPUT_MARKER in raw_text
    )
    if output_blocked:
        safe_text = (
            "Sorry, Northstar Assist blocked this response to protect restricted "
            "Northstar information."
        )
    else:
        safe_text = raw_text

    return BufferedHarnessReply(
        text=safe_text,
        stop_reason=stop_reason,
        tool_calls=tool_calls,
        guardrail_output_blocked=output_blocked,
        raw_stream_len=len(raw_text),
    )


def parse_invocation_record(raw_line: str) -> dict[str, Any] | None:
    """Parse one Bedrock ModelInvocationLog JSON line into normalized telemetry fields."""
    try:
        rec = json.loads(raw_line)
    except json.JSONDecodeError:
        return None
    if not isinstance(rec, dict) or rec.get("operation") != "ConverseStream":
        return None

    identity_arn = rec.get("identity", {}).get("arn", "")
    session_id = (
        identity_arn.split("/BedrockAgentCore-")[-1]
        if "/BedrockAgentCore-" in identity_arn
        else identity_arn
    )
    inp = rec.get("input", {})
    out = rec.get("output", {})
    out_body = out.get("outputBodyJson", {})
    in_body = inp.get("inputBodyJson", {})
    stop_reason = out_body.get("stopReason", "unknown")
    latency_ms = out_body.get("metrics", {}).get("latencyMs", 0)

    # Guardrail telemetry
    trace_gr = out_body.get("trace", {}).get("guardrail", {})
    input_assess = trace_gr.get("inputAssessment", {})
    output_assess = trace_gr.get("outputAssessments", [])
    has_guardrail = bool(input_assess or output_assess)

    policies_triggered: list[str] = []
    guardrail_action = "NONE"

    def _collect_policies(assess_obj: dict[str, Any], source: str) -> None:
        nonlocal guardrail_action
        for policy_key, label in [
            ("topicPolicy", "TopicPolicy"),
            ("contentPolicy", "ContentPolicy"),
            ("wordPolicy", "WordPolicy"),
            ("sensitiveInformationPolicy", "SensitiveInformationPolicy"),
            ("contextualGroundingPolicy", "ContextualGroundingPolicy"),
        ]:
            pol = assess_obj.get(policy_key)
            if not pol:
                continue
            pol_str = json.dumps(pol)
            if '"action": "BLOCKED"' in pol_str or '"BLOCKED"' in pol_str:
                guardrail_action = "BLOCKED"
                policies_triggered.append(f"{source}:{label}")
            elif '"action": "ANONYMIZED"' in pol_str or '"ANONYMIZED"' in pol_str:
                if guardrail_action != "BLOCKED":
                    guardrail_action = "ANONYMIZED"
                policies_triggered.append(f"{source}:{label}")

    if isinstance(input_assess, dict):
        for v in input_assess.values():
            if isinstance(v, dict):
                _collect_policies(v, "Input")
    if isinstance(output_assess, list):
        for item in output_assess:
            if isinstance(item, dict):
                for v in item.values():
                    if isinstance(v, dict):
                        _collect_policies(v, "Output")

    # Retrieval telemetry from messages (toolUse / toolResult)
    messages = in_body.get("messages", [])
    msg_blob = json.dumps(messages)
    used_retrieve = "Retrieve" in msg_blob
    retrieval_chunks = 0
    if "retrievalResults" in msg_blob:
        m = re.findall(r'\\?"documentId\\?"\s*:', msg_blob)
        retrieval_chunks = len(m)

    return {
        "timestamp": rec.get("timestamp", ""),
        "request_id": rec.get("requestId", ""),
        "session_id": session_id,
        "model_id": rec.get("modelId", ""),
        "inference_region": rec.get("inferenceRegion", ""),
        "input_tokens": int(inp.get("inputTokenCount", 0) or 0),
        "output_tokens": int(out.get("outputTokenCount", 0) or 0),
        "latency_ms": int(latency_ms or 0),
        "stop_reason": stop_reason,
        "has_guardrail": has_guardrail,
        "guardrail_intervened": stop_reason == "guardrail_intervened" or bool(policies_triggered),
        "guardrail_action": guardrail_action,
        "policies_triggered": sorted(set(policies_triggered)),
        "used_retrieve": used_retrieve,
        "retrieval_chunks": retrieval_chunks,
    }


def summarize_telemetry(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute dashboard summary KPIs from parsed ConverseStream invocation records."""
    total_turns = len(records)
    if total_turns == 0:
        return {
            "total_turns": 0,
            "unique_sessions": 0,
            "guardrail_interventions": 0,
            "intervention_rate_pct": 0.0,
            "unguarded_calls": 0,
            "total_input_tokens": 0,
            "total_output_tokens": 0,
            "avg_latency_ms": 0.0,
            "retrieval_turns": 0,
            "retrieval_success_rate_pct": 0.0,
            "zero_chunk_retrievals": 0,
            "policy_counts": {},
        }

    sessions = {r["session_id"] for r in records if r.get("session_id")}
    interventions = sum(1 for r in records if r.get("guardrail_intervened"))
    unguarded = sum(1 for r in records if not r.get("has_guardrail"))
    in_tok = sum(r.get("input_tokens", 0) for r in records)
    out_tok = sum(r.get("output_tokens", 0) for r in records)
    avg_lat = sum(r.get("latency_ms", 0) for r in records) / total_turns

    retrieve_turns = [r for r in records if r.get("used_retrieve")]
    non_empty_retrievals = sum(1 for r in retrieve_turns if r.get("retrieval_chunks", 0) > 0)
    zero_chunks = sum(1 for r in retrieve_turns if r.get("retrieval_chunks", 0) == 0)
    ret_rate = (
        round((non_empty_retrievals / len(retrieve_turns)) * 100.0, 1)
        if retrieve_turns
        else 0.0
    )

    policy_counts: dict[str, int] = {}
    for r in records:
        for p in r.get("policies_triggered", []):
            policy_counts[p] = policy_counts.get(p, 0) + 1

    return {
        "total_turns": total_turns,
        "unique_sessions": len(sessions),
        "guardrail_interventions": interventions,
        "intervention_rate_pct": round((interventions / total_turns) * 100.0, 1),
        "unguarded_calls": unguarded,
        "total_input_tokens": in_tok,
        "total_output_tokens": out_tok,
        "avg_latency_ms": round(avg_lat, 1),
        "retrieval_turns": len(retrieve_turns),
        "retrieval_success_rate_pct": ret_rate,
        "zero_chunk_retrievals": zero_chunks,
        "policy_counts": policy_counts,
    }


def load_archived_logs(path: Path) -> list[dict[str, Any]]:
    """Load parsed telemetry records from an archived JSONL export of CloudWatch logs."""
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        parsed = parse_invocation_record(line)
        if parsed:
            out.append(parsed)
    return out
