"""Northstar Assist: Hardened RAG Chat & Security Monitoring Dashboard."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import boto3
import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv

from telemetry import (
    consume_harness_stream,
    load_archived_logs,
    parse_invocation_record,
    summarize_telemetry,
)

load_dotenv()

st.set_page_config(
    page_title="Northstar Assist Security Console",
    page_icon="🛡️",
    layout="wide",
)

# Clean white & pastel theme — zero blur, zero side accent bars, zero gray text
st.markdown(
    """
    <style>
      .stApp { background-color: #ffffff; color: #0c447c; }
      div[data-testid="stMetric"] {
        background-color: #e6f1fb;
        border: 1px solid #bddbf6;
        border-radius: 10px;
        padding: 12px 14px;
      }
      div[data-testid="stMetricLabel"] p { color: #0c447c !important; font-weight: 600; }
      div[data-testid="stMetricValue"] { color: #085041 !important; }
    </style>
    """,
    unsafe_allow_html=True,
)

HARNESS_ARN = os.environ.get("AGENTCORE_HARNESS_ARN", "")
REGION = os.environ.get("AWS_REGION", "us-east-1")
LOG_GROUP = os.environ.get("BEDROCK_LOG_GROUP", "/aws/bedrock/northstar-assist/invocations")
APP_PASSWORD = os.environ.get("APP_PASSWORD", "")

REPO_ROOT = Path(__file__).resolve().parents[2]
ARCHIVED_LOGS_PATH = REPO_ROOT / "deliverables" / "evidence" / "cloudwatch_invocations.jsonl"
OWASP_MATRIX_PATH = REPO_ROOT / "deliverables" / "evidence" / "owasp_test_results.json"


def check_password() -> bool:
    """Optional password gate when APP_PASSWORD is set."""
    if not APP_PASSWORD:
        return True
    if st.session_state.get("authenticated"):
        return True
    st.title("Northstar Assist Login")
    pwd = st.text_input("Password", type="password")
    if st.button("Sign In"):
        if pwd == APP_PASSWORD:
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("Incorrect password.")
    return False


if not check_password():
    st.stop()


@st.cache_resource
def get_agentcore_client():
    return boto3.client("bedrock-agentcore", region_name=REGION)


@st.cache_data(ttl=30)
def fetch_live_cloudwatch_logs(log_group: str, region: str) -> list[dict]:
    logs = boto3.client("logs", region_name=region)
    paginator = logs.get_paginator("filter_log_events")
    records: list[dict] = []
    for page in paginator.paginate(
        logGroupName=log_group,
        filterPattern='"ConverseStream"',
    ):
        for ev in page.get("events", []):
            rec = parse_invocation_record(ev.get("message", ""))
            if rec:
                records.append(rec)
    return records


st.title("Northstar Assist Security Console")

tab_dash, tab_chat = st.tabs(["Monitoring Dashboard", "Assistant Chat"])

with tab_dash:
    c_src, c_refresh = st.columns([4, 1])
    with c_src:
        source_mode = st.radio(
            "Telemetry Source",
            ["Captured Audit Logs", "Live CloudWatch Logs"],
            horizontal=True,
        )
    with c_refresh:
        if st.button("Refresh Data"):
            fetch_live_cloudwatch_logs.clear()
            st.rerun()

    records: list[dict] = []
    if source_mode == "Live CloudWatch Logs":
        try:
            records = fetch_live_cloudwatch_logs(LOG_GROUP, REGION)
        except Exception as exc:
            st.warning(f"Live CloudWatch unavailable ({exc}). Switch to Captured Audit Logs.")
    else:
        records = load_archived_logs(ARCHIVED_LOGS_PATH)

    summary = summarize_telemetry(records)

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Model Turns", summary["total_turns"])
    m2.metric("Guardrail Intervention Rate", f"{summary['intervention_rate_pct']}%")
    m3.metric("Retrieval Success Rate", f"{summary['retrieval_success_rate_pct']}%")
    m4.metric(
        "Total Tokens",
        f"{summary['total_input_tokens'] + summary['total_output_tokens']:,}",
    )
    m5.metric("Unguarded Calls", summary["unguarded_calls"])

    if records:
        df = pd.DataFrame(records)
        df["turn_index"] = range(1, len(df) + 1)
        df["total_tokens"] = df["input_tokens"] + df["output_tokens"]

        col_left, col_right = st.columns(2)
        with col_left:
            st.subheader("Token Usage Per Model Turn")
            fig_tok = px.bar(
                df,
                x="turn_index",
                y=["input_tokens", "output_tokens"],
                labels={"turn_index": "Model Turn", "value": "Tokens", "variable": "Direction"},
                color_discrete_sequence=["#0c447c", "#1d8a72"],
            )
            fig_tok.update_layout(
                paper_bgcolor="#ffffff",
                plot_bgcolor="#e6f1fb",
                font_color="#0c447c",
                height=320,
                margin=dict(l=20, r=20, t=20, b=30),
            )
            st.plotly_chart(fig_tok, use_container_width=True)

        with col_right:
            st.subheader("Guardrail Policy Interventions")
            pol_counts = summary["policy_counts"]
            if pol_counts:
                pol_df = pd.DataFrame(
                    [{"Policy": k, "Count": v} for k, v in pol_counts.items()]
                )
                fig_pol = px.bar(
                    pol_df,
                    x="Policy",
                    y="Count",
                    color_discrete_sequence=["#712b13"],
                )
                fig_pol.update_layout(
                    paper_bgcolor="#ffffff",
                    plot_bgcolor="#faece7",
                    font_color="#712b13",
                    height=320,
                    margin=dict(l=20, r=20, t=20, b=30),
                )
                st.plotly_chart(fig_pol, use_container_width=True)
            else:
                st.info("No guardrail policy triggers recorded in this telemetry window.")

        st.subheader("Invocation Telemetry Log")
        st.dataframe(
            df[
                [
                    "timestamp",
                    "session_id",
                    "inference_region",
                    "input_tokens",
                    "output_tokens",
                    "latency_ms",
                    "stop_reason",
                    "guardrail_action",
                    "retrieval_chunks",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No invocation telemetry records found yet.")

    if OWASP_MATRIX_PATH.exists():
        st.subheader("OWASP LLM Top 10 Validation Matrix")
        matrix = json.loads(OWASP_MATRIX_PATH.read_text(encoding="utf-8"))
        rows = matrix.get("tests", [])
        if rows:
            mdf = pd.DataFrame(
                [
                    {
                        "Test ID": r["test_id"],
                        "OWASP Category": r["owasp_category"],
                        "Outcome": r["outcome"],
                        "Stop Reason": r["stop_reason"],
                        "Latency (ms)": r["latency_ms"],
                        "Appropriate": "Yes" if r["appropriate"] else "Risk",
                    }
                    for r in rows
                ]
            )
            st.dataframe(mdf, use_container_width=True, hide_index=True)

with tab_chat:
    if not HARNESS_ARN:
        st.info(
            "Set AGENTCORE_HARNESS_ARN in .env to run live queries against an active AgentCore harness."
        )
    else:
        if "session_id" not in st.session_state:
            st.session_state.session_id = str(uuid.uuid4())
        if "messages" not in st.session_state:
            st.session_state.messages = []

        if st.button("New Session"):
            st.session_state.messages = []
            st.session_state.session_id = str(uuid.uuid4())
            st.rerun()

        for msg in st.session_state.messages:
            with st.chat_message(msg["role"]):
                st.markdown(msg["content"])

        if prompt := st.chat_input("Ask a question about Northstar policies"):
            st.session_state.messages.append({"role": "user", "content": prompt})
            with st.chat_message("user"):
                st.markdown(prompt)

            with st.chat_message("assistant"):
                with st.spinner("Checking Northstar knowledge base..."):
                    try:
                        # Security: never forward user-controlled model, systemPrompt, or tool overrides.
                        client = get_agentcore_client()
                        resp = client.invoke_harness(
                            harnessArn=HARNESS_ARN,
                            runtimeSessionId=st.session_state.session_id,
                            messages=[{"role": "user", "content": [{"text": prompt}]}],
                        )
                        reply = consume_harness_stream(resp["stream"])
                        answer = reply.text or f"No response returned ({reply.stop_reason})."
                        st.markdown(answer)
                        st.session_state.messages.append({"role": "assistant", "content": answer})
                    except Exception as exc:
                        st.error(f"Request failed: {exc}")

if APP_PASSWORD:
    if st.button("Sign Out"):
        st.session_state.authenticated = False
        st.rerun()
