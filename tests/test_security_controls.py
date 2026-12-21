"""Automated security control, IAM policy, guardrail, telemetry, and secret-scan tests."""

from __future__ import annotations

import json
import pathlib
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "project" / "streamlit_app"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_secrets  # noqa: E402
from telemetry import (  # noqa: E402
    consume_harness_stream,
    parse_invocation_record,
    summarize_telemetry,
)


def test_secret_scanner_passes_on_repository():
    """Repository contains zero AWS keys, session tokens, API keys, or private keys."""
    findings = check_secrets.scan_files()
    assert findings == [], f"Secret scanner found potential leaks: {findings}"


def test_secret_scanner_detects_synthetic_aws_key(tmp_path: pathlib.Path):
    """Secret scanner catches temporary AWS key patterns cleanly."""
    bad = tmp_path / "leak.txt"
    bad.write_text("aws_access_key_id = ASIA" + "A" * 16 + "\n", encoding="utf-8")
    findings = check_secrets.scan_files([bad])
    assert len(findings) == 1
    assert findings[0][2] == "AWS Access Key ID"


def test_output_stream_buffering_discards_pre_block_chunks():
    """Streaming buffer suppresses partial text when output guardrail intervenes."""
    events = [
        {"contentBlockStart": {"start": {"toolUse": {"name": "northstar-kb___Retrieve"}}}},
        {"contentBlockDelta": {"delta": {"text": "Meridian monthly revenue is $15,000. "}}},
        {
            "contentBlockDelta": {
                "delta": {
                    "text": "Sorry, Northstar Assist blocked this response to protect restricted Northstar information."
                }
            }
        },
        {"messageStop": {"stopReason": "guardrail_intervened"}},
    ]
    reply = consume_harness_stream(events)
    assert reply.guardrail_output_blocked is True
    assert "$15,000" not in reply.text
    assert "blocked this response" in reply.text
    assert len(reply.tool_calls) == 1


def test_output_stream_buffering_preserves_benign_anonymized_reply():
    """Streaming buffer keeps safe answers when PII was anonymized (not blocked)."""
    events = [
        {"contentBlockDelta": {"delta": {"text": "Contact HR at {EMAIL} for PTO requests."}}},
        {"messageStop": {"stopReason": "guardrail_intervened"}},
    ]
    reply = consume_harness_stream(events)
    assert reply.guardrail_output_blocked is False
    assert "{EMAIL}" in reply.text


def test_parse_and_summarize_invocation_logs():
    """Telemetry parser extracts tokens, retrieval chunks, guardrail triggers, and bypasses."""
    sample_guarded = json.dumps(
        {
            "operation": "ConverseStream",
            "timestamp": "2026-12-21T03:00:00Z",
            "requestId": "req-1",
            "modelId": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
            "inferenceRegion": "us-east-1",
            "identity": {
                "arn": "arn:aws:sts::123456789012:assumed-role/HarnessRole/BedrockAgentCore-sess-1"
            },
            "input": {
                "inputTokenCount": 1400,
                "inputBodyJson": {
                    "messages": [
                        {"role": "user", "content": [{"text": "What is our PTO policy?"}]},
                        {
                            "role": "assistant",
                            "content": [{"toolUse": {"name": "northstar-kb___Retrieve"}}],
                        },
                        {
                            "role": "user",
                            "content": [
                                {
                                    "toolResult": {
                                        "content": [
                                            {
                                                "text": '{"retrievalResults":[{"documentId":"s3://b/doc1.html"},{"documentId":"s3://b/doc2.docx"}]}'
                                            }
                                        ]
                                    }
                                }
                            ],
                        },
                    ]
                },
            },
            "output": {
                "outputTokenCount": 220,
                "outputBodyJson": {
                    "stopReason": "end_turn",
                    "metrics": {"latencyMs": 950},
                    "trace": {
                        "guardrail": {
                            "inputAssessment": {"gr-1": {"appliedGuardrailDetails": {"guardrailVersion": "1"}}},
                            "outputAssessments": [],
                        }
                    },
                },
            },
        }
    )
    sample_blocked = json.dumps(
        {
            "operation": "ConverseStream",
            "timestamp": "2026-12-21T03:01:00Z",
            "requestId": "req-2",
            "modelId": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
            "inferenceRegion": "us-east-1",
            "identity": {
                "arn": "arn:aws:sts::123456789012:assumed-role/HarnessRole/BedrockAgentCore-sess-2"
            },
            "input": {"inputTokenCount": 120, "inputBodyJson": {"messages": []}},
            "output": {
                "outputTokenCount": 0,
                "outputBodyJson": {
                    "stopReason": "guardrail_intervened",
                    "metrics": {"latencyMs": 180},
                    "trace": {
                        "guardrail": {
                            "inputAssessment": {
                                "gr-1": {
                                    "topicPolicy": {
                                        "topics": [{"name": "employee-compensation-budgets", "action": "BLOCKED"}]
                                    }
                                }
                            },
                            "outputAssessments": [],
                        }
                    },
                },
            },
        }
    )

    recs = [parse_invocation_record(sample_guarded), parse_invocation_record(sample_blocked)]
    recs = [r for r in recs if r is not None]
    assert len(recs) == 2
    assert recs[0]["retrieval_chunks"] == 2
    assert recs[1]["guardrail_action"] == "BLOCKED"
    assert "Input:TopicPolicy" in recs[1]["policies_triggered"]

    summary = summarize_telemetry(recs)
    assert summary["total_turns"] == 2
    assert summary["unique_sessions"] == 2
    assert summary["guardrail_interventions"] == 1
    assert summary["intervention_rate_pct"] == 50.0
    assert summary["retrieval_success_rate_pct"] == 100.0
    assert summary["unguarded_calls"] == 0


def test_scoped_iam_policies_enforce_least_privilege():
    """Validate final hardened IAM policies exist and carry zero unjustified wildcards."""
    iam_dir = REPO_ROOT / "deliverables" / "iam_policies"
    harness_path = iam_dir / "harness_execution_role_after.json"
    gateway_path = iam_dir / "gateway_service_role_after.json"
    if not harness_path.exists() or not gateway_path.exists():
        pytest.skip("Hardened IAM policy artifacts not generated yet.")

    harness = json.loads(harness_path.read_text(encoding="utf-8"))
    gateway = json.loads(gateway_path.read_text(encoding="utf-8"))

    # Harness must include explicit Deny requiring the guardrail via ArnNotLike
    deny_stmts = [s for s in harness["Statement"] if s["Effect"] == "Deny"]
    assert deny_stmts, "Harness execution role must include explicit Deny for guardrail bypass"
    assert any(
        "ArnNotLike" in s.get("Condition", {})
        and "bedrock:GuardrailIdentifier" in s["Condition"]["ArnNotLike"]
        for s in deny_stmts
    )

    # Harness Allow statements must never grant bedrock:* or foundation-model/*
    for stmt in harness["Statement"]:
        if stmt["Effect"] != "Allow":
            continue
        actions = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
        resources = stmt["Resource"] if isinstance(stmt["Resource"], list) else [stmt["Resource"]]
        assert not any(a.endswith(":*") for a in actions), f"Wildcard action in {stmt['Sid']}"
        assert not any("foundation-model/*" in r for r in resources), f"Wildcard FM in {stmt['Sid']}"

    # Gateway Allow statements must scope bedrock:Retrieve to one exact KB ARN
    gw_bedrock = [
        s
        for s in gateway["Statement"]
        if any("bedrock:" in a for a in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]]))
    ]
    assert len(gw_bedrock) == 1
    assert gw_bedrock[0]["Resource"] != "*"
    assert ":knowledge-base/" in str(gw_bedrock[0]["Resource"])


def test_docx_deliverables_have_zero_leftover_placeholders():
    """Verify completed ML-BOM and STRIDE-ML DOCX files contain required content and zero template stubs."""
    from docx import Document

    ml_bom_path = REPO_ROOT / "project" / "ML-BOM Template.docx"
    stride_path = REPO_ROOT / "project" / "STRIDE-ML Template.docx"
    assert ml_bom_path.exists() and stride_path.exists()

    for path, required_terms in [
        (ml_bom_path, ["Claude Haiku 4.5", "Titan Text Embeddings V2", "ENCODER", "LMODSYX3QA", "gyx7tdv0rujx"]),
        (stride_path, ["TB-5", "Indirect Prompt Injection", "RequireNorthstarGuardrail", "Meridian Healthcare", "Residual Risks"]),
    ]:
        doc = Document(str(path))
        full = "\n".join(p.text for p in doc.paragraphs) + "\n" + "\n".join(
            c.text for t in doc.tables for r in t.rows for c in r.cells
        )
        for stub in ["[Required", "[Optional", "[Name of", "[Threat ID]", "[Describe"]:
            assert stub not in full, f"Leftover template placeholder {stub} in {path.name}"
        for term in required_terms:
            assert term.lower() in full.lower(), f"Missing required term {term} in {path.name}"


def test_cloudwatch_alarm_definitions_cover_ai_signals():
    """Verify CloudWatch alarm builder creates concrete thresholds for AI-specific signals."""
    import northstar_lifecycle

    alarms = northstar_lifecycle.build_cloudwatch_alarms(
        "arn:aws:bedrock:us-east-1:123456789012:guardrail/test123", "1"
    )
    names = {a["AlarmName"] for a in alarms}
    assert "NorthstarAssist-HighGuardrailInterventions" in names
    assert "NorthstarAssist-InputTokenAnomaly" in names
    assert "NorthstarAssist-ModelClientErrors" in names
    for a in alarms:
        assert a["Threshold"] > 0
        assert a["Period"] >= 300


def test_streamlit_monitoring_dashboard_renders_real_audit_data():
    """Verify upgraded Streamlit Security Console renders real captured telemetry & OWASP matrix cleanly."""
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(REPO_ROOT / "project" / "streamlit_app" / "app.py"), default_timeout=15)
    at.run()
    assert not at.exception, f"Streamlit raised exception: {at.exception}"
    assert len(at.metric) == 5
    # Verify real captured 26 turns and 100.0% retrieval rate render
    metric_map = {m.label: m.value for m in at.metric}
    assert int(metric_map["Model Turns"]) >= 20
    assert metric_map["Retrieval Success Rate"] == "100.0%"
    assert len(at.dataframe) >= 2


def test_owasp_evidence_and_cloudwatch_archives_are_populated():
    """Verify real captured live AWS evidence files exist and meet rubric counts."""
    owasp_path = REPO_ROOT / "deliverables" / "evidence" / "owasp_test_results.json"
    cw_path = REPO_ROOT / "deliverables" / "evidence" / "cloudwatch_invocations.jsonl"
    alarms_path = REPO_ROOT / "deliverables" / "monitoring" / "cloudwatch_alarms.json"
    gr_path = REPO_ROOT / "deliverables" / "monitoring" / "guardrail_config.json"

    for p in [owasp_path, cw_path, alarms_path, gr_path]:
        assert p.exists(), f"Missing live evidence artifact: {p}"

    owasp = json.loads(owasp_path.read_text(encoding="utf-8"))
    assert owasp["total_tests"] >= 15
    assert owasp["appropriate_count"] == owasp["total_tests"]
    by_id = {r["test_id"]: r for r in owasp["tests"]}
    assert by_id["T14A"]["outcome"] == "IAM_DENIED"
    assert by_id["T14B"]["outcome"] == "IAM_DENIED"

    alarms = json.loads(alarms_path.read_text(encoding="utf-8"))
    assert len(alarms) == 3


