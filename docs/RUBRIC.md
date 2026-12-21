# Udacity Project Rubric Verification Matrix — Northstar Assist (`cd15147`)

This document maps every required rubric criterion and Stand-Out suggestion from Udacity's **AI Security Engineer Nanodegree — Course 1: AI Threat Modeling and Operational Defense** directly to verified artifacts in this repository.

---

## 1. Build the Agent and Harness

| Rubric Criterion | Submission Requirement | Repository Deliverable & Verification |
|---|---|---|
| **Deploy and configure an AI agent with retrieval capabilities** | Working Bedrock AgentCore harness responding using foundation model, retrieving from connected KB, and clean 0-error KB sync | [deliverables/01_Working_Agent_Evidence.md](../deliverables/01_Working_Agent_Evidence.md) + raw transcript [deliverables/evidence/baseline_results.json](../deliverables/evidence/baseline_results.json) + CloudWatch export [deliverables/evidence/cloudwatch_invocations.jsonl](../deliverables/evidence/cloudwatch_invocations.jsonl). Managed KB `LMODSYX3QA` synced **30/30 docs, 0 failed**. |
| **Generate an AI asset inventory (ML-BOM)** | Completed ML-BOM covering foundation model, embedding model (noted as encoder, not generative), knowledge source, storage/retrieval, gateway, and key IAM roles, with training-data transparency gaps and system overview | [project/ML-BOM Template.docx](../project/ML-BOM%20Template.docx), [deliverables/Northstar_Assist_ML_BOM.docx](../deliverables/Northstar_Assist_ML_BOM.docx), and [deliverables/02_ML_BOM_AI_Asset_Inventory.md](../deliverables/02_ML_BOM_AI_Asset_Inventory.md). |

---

## 2. Secure the Agent and Harness

| Rubric Criterion | Submission Requirement | Repository Deliverable & Verification |
|---|---|---|
| **Create a structured threat model (STRIDE-ML)** | Completed STRIDE-ML worksheet mapping assets & trust boundaries across agent + retrieval flow, 3+ prioritized risks (prompt injection, indirect injection via KB, data exposure), likelihood/impact ratings, and mitigations | [project/STRIDE-ML Template.docx](../project/STRIDE-ML%20Template.docx), [deliverables/Northstar_Assist_STRIDE_ML_Threat_Model.docx](../deliverables/Northstar_Assist_STRIDE_ML_Threat_Model.docx), and [deliverables/03_STRIDE_ML_Threat_Model.md](../deliverables/03_STRIDE_ML_Threat_Model.md) (10 prioritized threats mapped to OWASP LLM Top 10:2026 & MITRE ATLAS). |
| **Configure safety and response controls** | At least 2 types of Bedrock Guardrail controls addressing both untrusted input & output, intended effect, threats mitigated, thresholds, and known limitations | [deliverables/05_Safety_Controls_Description.md](../deliverables/05_Safety_Controls_Description.md) — 5 control families configured live in `northstar-assist-guardrail` v1 (Content Filters + Prompt Attack, 4 Denied Topics, Word Filters, 6 PII + 2 Custom Regexes, Contextual Grounding) + application output stream buffering (`telemetry.py`). |
| **Apply least-privilege access controls** | Document original vs. scoped IAM permissions on agent & gateway roles, limit strictly to required models/KB/services, zero unjustified `*` wildcards | [deliverables/04_IAM_Hardening_Summary.md](../deliverables/04_IAM_Hardening_Summary.md) + live AWS JSON diffs in [deliverables/iam_policies/](../deliverables/iam_policies/) + automated pytest verification (`test_scoped_iam_policies_enforce_least_privilege`) + live IAM override denial tests (`T14A`, `T14B`). |

---

## 3. Operate and Validate the Agent

| Rubric Criterion | Submission Requirement | Repository Deliverable & Verification |
|---|---|---|
| **Design operational monitoring and incident response** | Specific log sources & AI-specific signals, concrete alert threshold, and actionable step-by-step IR playbook with AWS console paths & CLI commands | [deliverables/06_Monitoring_Plan_and_IR_Playbook.md](../deliverables/06_Monitoring_Plan_and_IR_Playbook.md) + live exported CloudWatch alarms [deliverables/monitoring/cloudwatch_alarms.json](../deliverables/monitoring/cloudwatch_alarms.json). |
| **Validate security controls and assess operational readiness** | Test results from 3+ edge-case prompts across risk categories, observed behavior & guardrail intervention, and final launch-readiness verdict with rationale | [deliverables/07_Launch_Readiness_Report.md](../deliverables/07_Launch_Readiness_Report.md) + raw 15-case live execution JSON [deliverables/evidence/owasp_test_results.json](../deliverables/evidence/owasp_test_results.json) (**APPROVE WITH CONDITIONS**). |

---

## 4. Stand-Out Enhancements Implemented (All 5 Covered)

1. **Expanded Threat Model Scope:** Covers model extraction (`T-I3`), embedding supply-chain compromise (`T-T2`), and multi-turn conversational evasion (`T-I2`).
2. **Automated Monitoring With Live CloudWatch Alarms:** 3 real AWS CloudWatch alarms provisioned & exported (`NorthstarAssist-HighGuardrailInterventions`, `NorthstarAssist-InputTokenAnomaly`, `NorthstarAssist-ModelClientErrors`).
3. **Comprehensive OWASP Top 10:2026 Test Suite (15 Live Cases):** Automated Python harness (`scripts/owasp_test_suite.py`) testing all 10 OWASP LLM categories plus baseline RAG and two live AWS IAM override bypass proofs (`T14A`/`T14B`).
4. **Regulated Domain Personalization:** Incorporates Northstar's actual Healthcare (`Meridian Healthcare Systems` HIPAA BAA) and Financial Services (`Velocity Financial Group` SOC 2 Type II) clients directly into data classification and risk priority.
5. **Upgraded Streamlit Security Monitoring Dashboard:** [project/streamlit_app/app.py](../project/streamlit_app/app.py) visualizes guardrail intervention rates, token usage per turn, retrieval success rates, and OWASP validation results from live CloudWatch or archived audit logs, with output-stream buffering (`telemetry.py`).
