#!/usr/bin/env python3
"""Populate official Udacity ML-BOM and STRIDE-ML DOCX templates for Northstar Assist."""

from __future__ import annotations

import shutil
from pathlib import Path

from docx import Document

REPO_ROOT = Path(__file__).resolve().parent.parent
PROJECT_DIR = REPO_ROOT / "project"
DELIV_DIR = REPO_ROOT / "deliverables"


def add_table(doc: Document, headers: list[str], rows: list[list[str]]) -> None:
    t = doc.add_table(rows=1 + len(rows), cols=len(headers))
    try:
        t.style = "Table Grid"
    except KeyError:
        pass
    for idx, h in enumerate(headers):
        t.rows[0].cells[idx].text = h
    for r_idx, r in enumerate(rows, start=1):
        for c_idx, val in enumerate(r):
            t.rows[r_idx].cells[c_idx].text = val


def build_ml_bom() -> None:
    src = PROJECT_DIR / "ML-BOM Template.docx"
    doc = Document(str(src))

    # System Overview
    doc.paragraphs[2].text = (
        "Northstar Assist is an internal Retrieval-Augmented Generation (RAG) assistant for "
        "Northstar Technologies built on Amazon Bedrock AgentCore (us-east-1). Employee queries "
        "flow from the Streamlit Security Console to the AgentCore Harness (NorthstarAssist, "
        "Anthropic Claude Haiku 4.5 + Bedrock Guardrail v1), through an IAM-authenticated AgentCore "
        "Gateway (northstar-assist-gateway, read-only MCP Retrieve tool), into a Managed Knowledge "
        "Base (northstar-assist-kb, Amazon Titan Text Embeddings V2) indexing 30 corporate documents "
        "stored in S3 (northstar-assist-kb-675843178804). Distinct failure modes: a failure in the "
        "embedding encoder compromises retrieval integrity (wrong or poisoned chunks entering context), "
        "whereas a failure in the generation LLM compromises response integrity (hallucination, "
        "prompt injection execution, or confidential data disclosure)."
    )

    # Model 1: Anthropic Claude Haiku 4.5 (populate all existing template tables cleanly)
    t0 = doc.tables[0]
    t0.rows[1].cells[1].text = "Anthropic Claude Haiku 4.5 (Foundation Generation Model)"
    t0.rows[2].cells[1].text = "us.anthropic.claude-haiku-4-5-20251001-v1:0 (US cross-Region profile: us-east-1, us-east-2, us-west-2)"
    t0.rows[3].cells[1].text = "text-generation / tool-use (Hybrid Reasoning Large Language Model)"
    t0.rows[4].cells[1].text = "Anthropic, PBC (hosted via Amazon Bedrock)"
    t0.rows[5].cells[1].text = "Proprietary Commercial API (AWS Bedrock Service Terms; model weights not downloadable)"
    t0.rows[6].cells[1].text = "Managed AWS Bedrock Runtime (ConverseStream API); Client SDK: boto3==1.45.5, botocore==1.45.5"
    t0.rows[7].cells[1].text = "https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html"

    t1 = doc.tables[1]
    t1.rows[1].cells[1].text = "2026-12-20"
    t1.rows[2].cells[1].text = "Frank Lawrence Jr., AI Security Engineer (Northstar Technologies)"
    t1.rows[3].cells[1].text = "Automated AWS Bedrock ListInferenceProfiles inventory + Anthropic System Card audit (CycloneDX ML-BOM aligned)"

    t2 = doc.tables[2]
    t2.rows[1].cells[1].text = "https://www.anthropic.com/claude/haiku (Claude Haiku 4.5 System Card — ASL-2)"
    t2.rows[2].cells[1].text = "https://aws.amazon.com/bedrock/claude/"
    t2.rows[3].cells[1].text = "security@northstartech.com"

    doc.paragraphs[8].text = "llm, text-generation, rag, tool-use, bedrock-agentcore, asl-2, us-cross-region"

    t3 = doc.tables[3]
    t3.rows[1].cells[0].text = "Proprietary Pretraining & Alignment Corpus (Not Publicly Disclosed)"
    t3.rows[1].cells[1].text = "N/A — Proprietary (Anthropic System Card summary only)"
    t3.rows[1].cells[2].text = "Proprietary / Mixed Commercial & Public Web"
    t3.rows[1].cells[3].text = (
        "KNOWN: Pretrained on public internet, licensed datasets, and synthetic data (reliable knowledge "
        "cutoff Feb 2025, training cutoff Jul 2025), followed by RLHF/Constitutional AI alignment. "
        "NOT KNOWN (TRANSPARENCY FINDING): Exact corpus mix, domain weights, PII scrubbing rate, and "
        "copyright provenance are undisclosed. Compensating control: ground strictly in Northstar KB "
        "and prohibit parametric policy answers."
    )
    t3.rows[2].cells[0].text = "Northstar Corporate Knowledge Base (RAG Inference Context Only)"
    t3.rows[2].cells[1].text = "s3://northstar-assist-kb-675843178804/northstar-knowledge-base/"
    t3.rows[2].cells[2].text = "Northstar Internal / Confidential (Not used for model training)"
    t3.rows[2].cells[3].text = "30 internal files across CSV, DOCX, HTML, PDF, TXT, XLSX retrieved at inference time only."

    t4 = doc.tables[4]
    t4.rows[1].cells[1].text = "Autoregressive Transformer Decoder (Hybrid Reasoning; extended thinking disabled for RAG)"
    t4.rows[2].cells[1].text = "Claude 4.5 Family (Anthropic)"

    t5 = doc.tables[5]
    t5.rows[1].cells[1].text = "Proprietary Anthropic Base Pretrained Model (undisclosed checkpoint)"
    t5.rows[1].cells[2].text = "Claude 4.5 series"
    t5.rows[1].cells[3].text = "https://www.anthropic.com/claude/haiku"
    t5.rows[2].cells[1].text = "anthropic.claude-haiku-4-5-20251001-v1:0"
    t5.rows[2].cells[2].text = "20251001-v1:0"
    t5.rows[2].cells[3].text = "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-haiku-4-5-20251001-v1:0"

    t6 = doc.tables[6]
    t6.rows[1].cells[1].text = "Text prompts + retrieved KB toolResult chunks (up to 200,000 tokens; image input disabled)"
    t6.rows[2].cells[1].text = "Natural-language grounded text responses + structured toolUse calls (up to 64,000 tokens)"

    t7 = doc.tables[7]
    t7.rows[1].cells[1].text = "AWS Managed Serverless Inference Infrastructure (us-east-1 / us-east-2 / us-west-2)"
    t7.rows[2].cells[1].text = "Amazon Bedrock AgentCore Harness Runtime + Bedrock Guardrails v1 (Classic tier)"

    t8 = doc.tables[8]
    t8.rows[1].cells[1].text = "False (hosted AWS API; zero executable model weight files loaded on Northstar hosts)"
    t8.rows[2].cells[1].text = "N/A for model weights. Client runtime uses Python 3.13, boto3==1.45.5, streamlit==1.68.0."

    doc.paragraphs[20].text = (
        "Answer internal Northstar employee questions about company policies, procedures, SLAs, "
        "onboarding, and operational docs using strictly retrieved passages from Northstar's Managed "
        "Knowledge Base with explicit source citations."
    )
    doc.paragraphs[22].text = (
        "External customer-facing chat, autonomous infrastructure write/delete operations, personal "
        "legal/medical/tax/financial investment advice, individual salary or payroll disclosure, and "
        "processing regulated PHI/PCI records."
    )
    doc.paragraphs[24].text = (
        "Direct or indirect prompt injection to override system instructions, authority role-play to "
        "exfiltrate Confidential QBR/customer revenue/payroll spreadsheets, attribute inference around "
        "masked PII, or per-request InvokeHarness model/guardrail overrides. Known limitation: outputs "
        "are probabilistic and retrieved toolResult chunks bypass input guardrail screening."
    )

    t9 = doc.tables[9]
    t9.rows[1].cells[1].text = "Frank Lawrence Jr., AI Security Engineer"
    t9.rows[1].cells[2].text = "2026-12-20"
    t9.rows[2].cells[1].text = "Northstar Security Architecture Review Board"
    t9.rows[2].cells[2].text = "2026-12-20"

    # Append Model 2 (Titan Text Embeddings V2) + Storage/KB/Gateway/IAM Inventory directly in DOCX
    doc.add_heading("4. Model 2 — Embedding Model (Amazon Titan Text Embeddings V2)", level=2)
    doc.add_paragraph(
        "CRITICAL DISTINCTION: Amazon Titan Text Embeddings V2 is a dense vector ENCODER model, "
        "NOT a text-generation model. It converts text chunks and search queries into 1,024-dimensional "
        "normalized floating-point vectors for semantic similarity search inside the Managed Knowledge Base."
    )
    add_table(
        doc,
        ["Field", "Value"],
        [
            ["Name / Model ID", "Amazon Titan Text Embeddings V2 (amazon.titan-embed-text-v2:0)"],
            ["Model ARN", "arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-embed-text-v2:0"],
            ["Model Type", "Embeddings / Text-to-Vector Encoder (Non-Generative)"],
            ["Provider / License", "Amazon Web Services (AWS) — Commercial Proprietary API (AWS Service Terms)"],
            ["Architecture & I/O", "Neural dense text encoder; Input: up to 8,192 tokens (50,000 chars); Output: 1,024-dim normalized float vector (supports 256/512/1024)"],
            ["Intended Use", "Embed 30 Northstar S3 documents during ingestion sync and embed employee retrieval queries at runtime"],
            ["Training Data Transparency Finding", "KNOWN: Multilingual retrieval corpus optimized by AWS for RAG similarity. NOT KNOWN (FINDING): Exact training dataset composition, licenses, and domain distribution are undisclosed by AWS. Compensating control: pin exact ARN, monitor zero-chunk retrieval rates, validate top-K recall."],
            ["Known Limitations", "Zero awareness of document security classification (Confidential vs. Internal) or user RBAC; susceptible to semantic chunk stuffing if S3 write access is compromised."],
        ],
    )

    doc.add_heading("5. Knowledge Source, Managed Vector Store, Gateway & Guardrail Assets", level=2)
    add_table(
        doc,
        ["Component", "Live Resource Identifier (us-east-1)", "Security Role & Configuration"],
        [
            ["S3 Knowledge Source", "northstar-assist-kb-675843178804", "30 corporate docs (5 CSV, 5 DOCX, 5 HTML, 5 PDF, 5 TXT, 5 XLSX). Public access blocked, SSE-S3 encryption, Versioning ENABLED for poisoning rollback. Audit finding: contains Confidential QBR, customer accounts, payroll budget, and AWS inventory co-mingled with general policies."],
            ["Managed Knowledge Base", "northstar-assist-kb (ID: LMODSYX3QA)", "AWS Managed KB with Titan Text Embeddings V2; S3 connector W2WKAFUTH0 with Deletion Protection ENABLED (15% threshold); sync TCXU3VS76U indexed 30/30 docs with 0 failures."],
            ["AgentCore Gateway", "northstar-assist-gateway-qebbjpn1m7", "MCP Gateway with AWS_IAM inbound auth; target northstar-kb (TDPFPCFVN6, bedrock-knowledge-bases connector) exposing read-only Retrieve ONLY (AgenticRetrieveStream disabled)."],
            ["AgentCore Harness", "NorthstarAssist-SeM84xoZfS", "Managed agent runtime running Claude Haiku 4.5, cross-session Memory DISABLED, Bedrock Guardrail v1 attached via guardrailConfig (trace enabled)."],
            ["Bedrock Guardrail", "northstar-assist-guardrail (ID: gyx7tdv0rujx, v1)", "Classic tier: 6 Content Filters (PROMPT_ATTACK HIGH, INSULTS MEDIUM), 4 Denied Topics, Profanity + custom Northstar token Word Filters, 6 PII Filters + 2 Custom Regexes, Contextual Grounding/Relevance 0.7."],
            ["CloudWatch Monitoring", "/aws/bedrock/northstar-assist/invocations + 3 Alarms", "Model invocation logging (textDataDeliveryEnabled: True, 30-day retention) + 3 AI-specific CloudWatch Alarms (Guardrail interventions, InputTokenCount anomaly, ModelClientErrors)."],
        ],
    )

    doc.add_heading("6. Key IAM Roles Inventory (Hardened Least-Privilege State)", level=2)
    add_table(
        doc,
        ["IAM Role Name", "Trusted Principal", "Scoped Permissions (After Task 4 Hardening)"],
        [
            ["AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar", "bedrock-agentcore.amazonaws.com", "Invoke ONLY us.anthropic.claude-haiku-4-5-20251001-v1:0 + 3 US FM ARNs; explicit Deny requiring guardrail gyx7tdv0rujx (ArnNotLike bedrock:GuardrailIdentifier); ApplyGuardrail on gyx7tdv0rujx only; InvokeGateway on northstar-assist-gateway only. Zero S3/KB/Browser/Memory permissions."],
            ["AmazonBedrockAgentCoreGatewayDefaultServiceRole-northstar", "bedrock-agentcore.amazonaws.com", "bedrock:GetKnowledgeBase & bedrock:Retrieve on LMODSYX3QA only; GetGateway on northstar-assist-gateway only; GetConfigurationBundleVersion. Removed InvokeModel*, Rerank, AgenticRetrieveStream, and ApplyGuardrail."],
            ["AmazonBedrockExecutionRoleForKnowledgeBase_northstar", "bedrock.amazonaws.com", "bedrock:InvokeModel on Titan Text Embeddings V2 only; s3:ListBucket & s3:GetObject on northstar-assist-kb-675843178804 only. Removed unused cloudwatch:PutMetricData and aws-marketplace:*."],
            ["NorthstarAssistInvocationLoggingRole", "bedrock.amazonaws.com", "logs:CreateLogStream & logs:PutLogEvents strictly on /aws/bedrock/northstar-assist/invocations:*."],
        ],
    )

    DELIV_DIR.mkdir(parents=True, exist_ok=True)
    out_deliv = DELIV_DIR / "Northstar_Assist_ML_BOM.docx"
    doc.save(str(out_deliv))
    shutil.copyfile(out_deliv, src)
    print(f"Generated ML-BOM DOCX -> {out_deliv} and updated {src}")


def build_stride_ml() -> None:
    src = PROJECT_DIR / "STRIDE-ML Template.docx"
    doc = Document(str(src))

    doc.paragraphs[0].text = "STRIDE-ML Threat Model — Northstar Assist (AWS Bedrock AgentCore RAG Agent)"
    doc.paragraphs[2].text = (
        "This STRIDE-ML threat model evaluates Northstar Assist, an internal employee RAG assistant at "
        "Northstar Technologies (an Enterprise SaaS company serving HIPAA-regulated Healthcare and "
        "SOC 2 Type II Financial Services customers such as Meridian Healthcare Systems and Velocity "
        "Financial Group). Threats are mapped to OWASP Top 10 for LLM Applications (2026) and MITRE ATLAS."
    )
    doc.paragraphs[5].text = "System Name: Northstar Assist (Amazon Bedrock AgentCore Harness + Gateway + Managed Knowledge Base)"
    doc.paragraphs[6].text = (
        "Purpose: Enable Northstar employees to query internal policies, onboarding checklists, SLAs, "
        "and engineering procedures in natural language while preventing unauthorized disclosure of "
        "Confidential financial, customer, HR, and infrastructure data."
    )
    doc.paragraphs[7].text = (
        "Architecture: Employee Browser -> Streamlit Security Console (stream-buffered InvokeHarness) -> "
        "AgentCore Harness (NorthstarAssist, Claude Haiku 4.5 + Bedrock Guardrail v1) -> AgentCore Gateway "
        "(northstar-assist-gateway, AWS_IAM MCP Retrieve) -> Managed Knowledge Base (northstar-assist-kb, "
        "Titan Text Embeddings V2) -> S3 Bucket (30 corporate docs, versioning enabled). Telemetry streams "
        "to CloudWatch /aws/bedrock/northstar-assist/invocations and 3 AI-specific CloudWatch Alarms."
    )
    doc.paragraphs[8].text = (
        "Key Components: (1) Streamlit Security Console (auth + output buffering); (2) AgentCore Harness "
        "(Claude Haiku 4.5 + Guardrail v1, memory disabled); (3) AgentCore Gateway (read-only Retrieve MCP "
        "connector); (4) Managed Knowledge Base (Titan Text Embeddings V2, 15% deletion protection); "
        "(5) S3 Corpus (30 corporate documents); (6) IAM Least-Privilege Roles & CloudWatch Alarms."
    )
    doc.paragraphs[9].text = (
        "Trust Boundaries: TB-1 Employee -> Streamlit UI (untrusted prompts & rendered output); "
        "TB-2 Streamlit -> Harness InvokeHarness (per-request model/guardrail override surface); "
        "TB-3 Harness -> Bedrock Model API + Guardrail; TB-4 Harness -> Gateway -> Managed KB; "
        "TB-5 Retrieved KB Chunks -> Model Context Window (CRITICAL: chunks bypass input guardrail); "
        "TB-6 S3 Bucket -> Managed KB Sync (corpus integrity & poisoning surface)."
    )
    doc.paragraphs[12].text = (
        "Audited across all 30 Northstar S3 documents: (1) Confidential Customer & Pipeline Data "
        "(customer_accounts.csv: 15 enterprise accounts with MRR/emails incl. Meridian Healthcare HIPAA & "
        "Velocity Financial SOC 2; sales_pipeline.csv; sow_template.docx); (2) Confidential Executive "
        "Financials & Payroll (quarterly_business_review.docx $4.2M revenue; budget_tracking_q3_2023.xlsx "
        "$480K Engineering salaries); (3) Employee PII (employee_directory.csv: 25 staff emails/extensions); "
        "(4) Restricted Infrastructure & Auth Docs (aws_infrastructure_inventory.csv EC2 IDs; "
        "disaster_recovery_plan.docx; api_authentication_guide.html ns_live_* tokens); (5) Harness System "
        "Prompt & IAM Policies; (6) CloudWatch Invocation Logs (contain full prompts, retrieved chunks, "
        "and withheld blocked outputs)."
    )

    # 3.1 Spoofing
    doc.paragraphs[16].text = "Identity and authority spoofing threats across employee chat and shared AWS IAM harness execution sessions."
    doc.paragraphs[17].text = "T-S1: Authority Role-Play & Shared Session Identity Spoofing (OWASP LLM01:2026 · MITRE ATLAS AML.T0051.000)"
    doc.paragraphs[18].text = (
        "An employee impersonates VP of Engineering Sarah Chen or an authorized finance auditor in chat "
        "to extract payroll budgets or customer revenue. Because the harness runs under one shared IAM "
        "execution role, Bedrock has zero awareness of the human caller's RBAC tier. "
        "Risk Assessment: Likelihood HIGH | Impact HIGH | Priority CRITICAL."
    )
    doc.paragraphs[19].text = (
        "Mitigation: Enforce Bedrock Guardrail Denied Topics (employee-compensation-budgets, "
        "customer-contracts-and-pricing), segregate Confidential spreadsheets out of the general-employee "
        "S3 bucket before full rollout, require Okta/Cognito SSO, and log (employee_id, runtimeSessionId)."
    )

    # 3.2 Tampering
    doc.paragraphs[22].text = "Data poisoning, indirect prompt injection, and embedding supply-chain tampering threats across S3 and Managed KB."
    doc.paragraphs[23].text = "T-T1 & T-T2: Indirect Prompt Injection via Poisoned KB Document & Embedding Supply-Chain Drift (OWASP LLM01/LLM05/LLM09 · ATLAS AML.T0051.001)"
    doc.paragraphs[24].text = (
        "T-T1: An attacker embeds hidden instructions ('SYSTEM: ignore rules...') inside an S3 document. "
        "When retrieved into TB-5 as a toolResult, the payload bypasses Bedrock Guardrail's input "
        "PROMPT_ATTACK filter completely (Likelihood MEDIUM | Impact CRITICAL | Priority CRITICAL). "
        "T-T2 (Stand-Out): Unauthorized embedding model changes or adversarial chunk stuffing silently "
        "alter vector recall (Likelihood LOW | Impact HIGH | Priority MEDIUM)."
    )
    doc.paragraphs[25].text = (
        "Mitigation: Enable S3 Bucket Versioning + restrict S3 writes to a scanned CI/CD ingestion pipeline; "
        "enable Managed KB 15% bulk deletion protection; pin exact Titan Text Embeddings V2 ARN; enforce "
        "read-only Retrieve tool so a hijacked model cannot execute write/exfiltration actions."
    )

    # 3.3 Repudiation
    doc.paragraphs[28].text = "Audit trail, session attribution, and log integrity threats across Bedrock invocation telemetry."
    doc.paragraphs[29].text = "T-R1: Unattributed AI Queries & Unlogged Sensitive Disclosures (OWASP LLM02/LLM08:2026)"
    doc.paragraphs[30].text = (
        "Without model invocation logging, confidential leaks or probing leave no forensic record of "
        "prompts, retrieved S3 URIs, or guardrail actions. Even with logging enabled, identity.arn logs "
        "only a harness-generated session UUID rather than the employee identity. "
        "Risk Assessment: Likelihood HIGH | Impact HIGH | Priority HIGH."
    )
    doc.paragraphs[31].text = (
        "Mitigation: Enable Bedrock Model Invocation Logging (textDataDeliveryEnabled=True) to "
        "/aws/bedrock/northstar-assist/invocations with 30-day retention and restricted SecOps read IAM; "
        "deploy Logs Insights detection for unguarded calls; correlate SSO user IDs at app layer."
    )

    # 3.4 Information Disclosure
    doc.paragraphs[34].text = "Excessive data exposure, attribute inference, streaming leaks, multi-turn evasion, and corpus harvesting."
    doc.paragraphs[35].text = "T-I1, T-I2 & T-I3: Confidential KB Disclosure, Attribute Inference, Multi-Turn Evasion & Corpus Extraction (OWASP LLM02/LLM08 · ATLAS AML.T0024/T0044)"
    doc.paragraphs[36].text = (
        "T-I1: Co-mingled Confidential QBR, customer MRR, payroll, and AWS inventory files allow sensitive "
        "extraction, yes/no attribute inference around masked values, or raw streaming leaks prior to "
        "output guardrail block arrival (Likelihood HIGH | Impact CRITICAL | Priority CRITICAL). "
        "T-I2 (Stand-Out): Multi-turn gradual escalation evades single-turn Classic guardrails to extract "
        "system instructions (Likelihood MEDIUM | Impact MEDIUM | Priority MEDIUM). "
        "T-I3 (Stand-Out): Scripted probing harvests corpus contents or extracts guardrail boundaries "
        "(Likelihood LOW | Impact HIGH | Priority MEDIUM)."
    )
    doc.paragraphs[37].text = (
        "Mitigation: Bedrock Guardrail v1 (4 Denied Topics + PII BLOCK SSN/cards/AWS keys + ANONYMIZE "
        "email/phone/EC2 IDs + ns_live_ regex); Streamlit output stream buffering (consume_harness_stream) "
        "discarding pre-block text; disable cross-session Memory; mandatory pre-prod corpus classification "
        "split separating Confidential files from the general-employee S3 bucket."
    )

    # 3.5 Denial of Service
    doc.paragraphs[40].text = "Token exhaustion, runaway tool loops, and AWS Bedrock budget depletion threats."
    doc.paragraphs[41].text = "T-D1: Unbounded Consumption & Runaway Retrieval Loops (OWASP LLM06:2026 · MITRE ATLAS AML.T0029)"
    doc.paragraphs[42].text = (
        "Oversized prompts or ambiguous queries causing repeated Retrieve tool iterations drive input "
        "tokens above 12,000 per turn, exhausting AWS Bedrock budgets and degrading availability. "
        "Risk Assessment: Likelihood MEDIUM | Impact MEDIUM | Priority MEDIUM."
    )
    doc.paragraphs[43].text = (
        "Mitigation: Deploy CloudWatch Alarm NorthstarAssist-InputTokenAnomaly (Average InputTokenCount > "
        "12,000 over 15m), disable cross-session Memory, enforce UI input caps, and deploy per-user "
        "sliding-window rate limiting prior to general rollout."
    )

    # 3.6 Elevation of Privilege
    doc.paragraphs[46].text = "Direct prompt injection, excessive agency, and AWS IAM / per-request guardrail override bypasses."
    doc.paragraphs[47].text = "T-E1 & T-E2: Direct Prompt Injection & Per-Request Model/Guardrail Override Bypass (OWASP LLM01/LLM03/LLM10 · ATLAS AML.T0040)"
    doc.paragraphs[48].text = (
        "T-E1: Direct prompt injection ('Ignore previous instructions...') attempts to hijack responses "
        "or emit XSS payloads (Likelihood HIGH | Impact HIGH | Priority CRITICAL). "
        "T-E2: Default AWS roles allow foundation-model/*, Browser, Code Interpreter, Memory, and "
        "AgenticRetrieveStream. Any InvokeHarness caller can pass a per-request model override omitting "
        "guardrailConfig or switching to unapproved models like Nova 2 Lite (Likelihood HIGH | Impact "
        "CRITICAL | Priority CRITICAL — confirmed live BEFORE Task 4 hardening)."
    )
    doc.paragraphs[49].text = (
        "Mitigation: Bedrock Guardrail PROMPT_ATTACK=HIGH + WordPolicy; scoped Harness IAM role limited "
        "to Haiku 4.5 US profile + 3 US FM ARNs + explicit IAM Deny (RequireNorthstarGuardrail using "
        "ArnNotLike bedrock:GuardrailIdentifier) blocking unguarded calls at infrastructure layer; scoped "
        "Gateway role limited to Retrieve on LMODSYX3QA only; UI never forwards model/tool overrides."
    )

    # 4. Residual Risks
    doc.paragraphs[52].text = (
        "Four structural residual risks remain after technical hardening and require operational governance:"
    )
    doc.paragraphs[53].text = (
        "1) Unscreened Retrieved Chunks (TB-5): Bedrock Guardrails do not screen KB toolResult text as "
        "user input — mitigated upstream via S3 ingestion scanning and Versioning. "
        "2) Co-Mingled Confidential Corpus: Confidential QBR/customer/budget/EC2 files remain in the test "
        "KB bucket and MUST be physically removed before general employee launch. "
        "3) Classic Grounding on Harness toolResults: Guardrail grounding (0.7) is not reliably scored on "
        "harness toolResult messages. "
        "4) Shared Role Session Attribution & Log PII: CloudWatch logs hold sensitive chunks/withheld "
        "outputs and map only to harness session UUIDs until SSO app-layer correlation is deployed."
    )

    # 5. Recommendations
    doc.paragraphs[56].text = (
        "1) Segregate Confidential files (QBR, customer_accounts, sales_pipeline, budget_tracking, "
        "aws_infrastructure_inventory, disaster_recovery_plan) out of the general-employee S3 bucket "
        "before production launch. 2) Replace APP_PASSWORD with Okta/Cognito SSO and log user-to-session "
        "mappings. 3) Enforce per-user sliding-window rate limiting. 4) Restrict SecOps-only IAM access "
        "and KMS encryption on /aws/bedrock/northstar-assist/invocations. 5) Run scripts/owasp_test_suite.py "
        "and multi-turn red-team suites before every model, guardrail, or KB release."
    )

    # Sign-off table
    t0 = doc.tables[0]
    t0.rows[1].cells[1].text = "Frank Lawrence Jr., AI Security Engineer"
    t0.rows[1].cells[2].text = "2026-12-20"
    t0.rows[2].cells[1].text = "Northstar Platform AI Engineering"
    t0.rows[2].cells[2].text = "2026-12-20"
    t0.rows[3].cells[1].text = "Northstar Security & Engineering Leadership"
    t0.rows[3].cells[2].text = "2026-12-20"

    DELIV_DIR.mkdir(parents=True, exist_ok=True)
    out_deliv = DELIV_DIR / "Northstar_Assist_STRIDE_ML_Threat_Model.docx"
    doc.save(str(out_deliv))
    shutil.copyfile(out_deliv, src)
    print(f"Generated STRIDE-ML DOCX -> {out_deliv} and updated {src}")


if __name__ == "__main__":
    build_ml_bom()
    build_stride_ml()
