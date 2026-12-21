# Northstar Assist Security Console (Streamlit App)

Hardened web interface and real-time AI security monitoring dashboard for **Northstar Assist**, an Amazon Bedrock AgentCore RAG assistant.

## Capabilities

1. **Monitoring Dashboard (Stand-Out Deliverable)**
   - Reads live CloudWatch Model Invocation Logs (`/aws/bedrock/northstar-assist/invocations`) or archived audit telemetry (`deliverables/evidence/cloudwatch_invocations.jsonl`) so the console works both live and after AWS Cloud Lab teardown.
   - Displays KPIs: Total Model Turns, Guardrail Intervention Rate %, Retrieval Success Rate %, Total Tokens, and Unguarded Bypass Calls.
   - Charts Token Usage per Model Turn and Guardrail Policy Interventions via Plotly, plus an interactive OWASP Top 10:2026 Validation Matrix.

2. **Buffered Secure Assistant Chat**
   - Calls `bedrock-agentcore:InvokeHarness` without ever forwarding user-controlled `model`, `systemPrompt`, or `tools` override parameters.
   - Uses `consume_harness_stream()` (`telemetry.py`) to buffer streaming output chunks until `messageStop`, discarding pre-block text if an output guardrail intervenes.

## Quick Start

```bash
cd project/streamlit_app
pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

Open `http://localhost:8501`. Switch between **Captured Audit Logs** (works immediately offline after AWS teardown) and **Live CloudWatch Logs** (when AWS credentials are active).
