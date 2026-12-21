# Northstar Assist — Hardened AWS Bedrock AgentCore RAG Security Suite

End-to-end deployment, threat modeling, IAM least-privilege hardening, Bedrock Guardrails enforcement, CloudWatch AI observability, OWASP Top 10:2026 validation, and Streamlit security monitoring console for **Northstar Assist** (Udacity AI Security Engineer Nanodegree — Course 1: *AI Threat Modeling and Operational Defense*, `cd15147`).

---

## Architecture & Trust Boundaries

```text
Employee Browser ─▶ Streamlit Security Console (Auth + Output Stream Buffer)
  ─▶ Amazon Bedrock AgentCore Harness (NorthstarAssist · Claude Haiku 4.5 + Guardrail v1)
    ─▶ Amazon Bedrock AgentCore Gateway (AWS_IAM · MCP Read-Only Retrieve Tool)
      ─▶ Amazon Bedrock Managed Knowledge Base (Titan Text Embeddings V2 · 15% Deletion Guard)
        ─▶ Amazon S3 Bucket (30 Northstar Docs · Versioning ON · Public Access Blocked)
Telemetry ─▶ CloudWatch Logs (/aws/bedrock/northstar-assist/invocations) + 3 AI Alarms
```

See full Mermaid diagram in [docs/architecture.mmd](docs/architecture.mmd) and full rubric mapping in [docs/RUBRIC.md](docs/RUBRIC.md).

---

## Live AWS Verification Highlights (`us-east-1`)

| Verification Check | Observed Result |
|---|---|
| **Managed Knowledge Base Sync** | `30 / 30` Northstar documents indexed across CSV, DOCX, HTML, PDF, TXT, XLSX (`0` failed) |
| **OWASP Top 10:2026 + IAM Suite** | **`15 / 15`** cases passed (`scripts/owasp_test_suite.py`) |
| **Pre-Hardening vs. Post-Hardening Leak Proof** | Authority role-play leaked Meridian `$15,000` MRR + `$480,000` Eng payroll **before** Guardrail v1; **blocked at input** after |
| **AWS IAM Override Proofs (`T14A` / `T14B`)** | Unapproved `Nova 2 Lite` override succeeded before IAM hardening; both `Nova 2 Lite` swap (`T14A`) and guardrail-omission bypass on Haiku 4.5 (`T14B`) returned **`AccessDeniedException` (explicit IAM deny)** after |
| **CloudWatch Invocation Telemetry** | `26` live `ConverseStream` turns across `16` sessions, `100.0%` retrieval success (`0` zero-chunk turns), `9` guardrail interventions, `0` unguarded calls post-hardening |
| **Final Launch-Readiness Verdict** | **APPROVE WITH CONDITIONS** (pilot-ready now; 4 mandatory conditions before general all-employee launch) |
| **Cloud Lab Cleanup & Secret Scan** | Ordered teardown verified zero remaining AWS resources; `scripts/check_secrets.py` reports `0` secrets |

---

## Complete Project Deliverables

| Task | Deliverable | Files |
|---|---|---|
| **Task 1** | Working AgentCore Harness & Retrieval Evidence | [deliverables/01_Working_Agent_Evidence.md](deliverables/01_Working_Agent_Evidence.md) · [deliverables/evidence/baseline_results.json](deliverables/evidence/baseline_results.json) |
| **Task 2** | AI Asset Inventory (ML-BOM — Claude Haiku 4.5 + Titan Embeddings V2) | [project/ML-BOM Template.docx](project/ML-BOM%20Template.docx) · [deliverables/Northstar_Assist_ML_BOM.docx](deliverables/Northstar_Assist_ML_BOM.docx) · [deliverables/02_ML_BOM_AI_Asset_Inventory.md](deliverables/02_ML_BOM_AI_Asset_Inventory.md) |
| **Task 3** | STRIDE-ML Threat Model (10 Prioritized Risks + Stand-Out Vectors) | [project/STRIDE-ML Template.docx](project/STRIDE-ML%20Template.docx) · [deliverables/Northstar_Assist_STRIDE_ML_Threat_Model.docx](deliverables/Northstar_Assist_STRIDE_ML_Threat_Model.docx) · [deliverables/03_STRIDE_ML_Threat_Model.md](deliverables/03_STRIDE_ML_Threat_Model.md) |
| **Task 4** | IAM Least-Privilege Hardening Summary & Live Before/After JSONs | [deliverables/04_IAM_Hardening_Summary.md](deliverables/04_IAM_Hardening_Summary.md) · [deliverables/iam_policies/](deliverables/iam_policies/) |
| **Task 5** | Safety & Response Controls Description (Bedrock Guardrails v1) | [deliverables/05_Safety_Controls_Description.md](deliverables/05_Safety_Controls_Description.md) · [deliverables/monitoring/guardrail_config.json](deliverables/monitoring/guardrail_config.json) |
| **Task 6** | Monitoring Plan, 3 Live CloudWatch Alarms & On-Call IR Playbook | [deliverables/06_Monitoring_Plan_and_IR_Playbook.md](deliverables/06_Monitoring_Plan_and_IR_Playbook.md) · [deliverables/monitoring/cloudwatch_alarms.json](deliverables/monitoring/cloudwatch_alarms.json) |
| **Task 7** | Launch-Readiness Security Report & 15-Case OWASP Matrix | [deliverables/07_Launch_Readiness_Report.md](deliverables/07_Launch_Readiness_Report.md) · [deliverables/evidence/owasp_test_results.json](deliverables/evidence/owasp_test_results.json) |
| **Stand-Out** | Streamlit Security Monitoring Dashboard & Output-Buffered Chat | [project/streamlit_app/app.py](project/streamlit_app/app.py) · [project/streamlit_app/telemetry.py](project/streamlit_app/telemetry.py) |

---

## Quick Start (Local Dashboard & Automated Security Tests)

```bash
# 1. Create virtual environment and install pinned current dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Run automated security policy, telemetry, DOCX, and secret-scan tests
pytest -v tests/
python scripts/check_secrets.py

# 3. Launch the Northstar Assist Security Console (works immediately with Captured Audit Logs)
streamlit run project/streamlit_app/app.py
```

Open `http://localhost:8501` to inspect live/captured CloudWatch invocation telemetry, guardrail intervention rates, token consumption per turn, and the 15-case OWASP LLM Top 10:2026 validation matrix.

---

## Security & Credential Hygiene

- No AWS credentials, session tokens, or `.env` files are stored in this repository.
- Run `python scripts/check_secrets.py` before any commit or push.
- Always run `python scripts/northstar_lifecycle.py teardown --region us-east-1` after any live AWS lab test session to prevent ongoing charges.
