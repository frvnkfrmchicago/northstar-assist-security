# Northstar Assist — AI Asset Inventory & Machine Learning Bill of Materials (ML-BOM)

> **Standard Alignment:** CycloneDX ML-BOM Specification (v1.5+), SPDX 3.x AI & Dataset Profile, NIST AI RMF 1.0 & NIST AI 600-1 Generative AI Profile  
> **System:** Northstar Assist (Internal Employee RAG Assistant — Northstar Technologies)  
> **Environment:** AWS Region `us-east-1` (Amazon Bedrock AgentCore + Amazon Bedrock + Amazon S3 + CloudWatch + IAM)  
> **Date:** December 20, 2026  

---

## 1. System Overview & Distinct Component Failure Modes

**Northstar Assist** is an internal retrieval-augmented generation (RAG) assistant for Northstar Technologies employees. Requests traverse six coupled components across explicit trust boundaries:

```text
Employee Browser ─▶ Streamlit Security Console (Buffered InvokeHarness)
  ─▶ Amazon Bedrock AgentCore Harness (NorthstarAssist · Claude Haiku 4.5 + Bedrock Guardrail v1)
    ─▶ Amazon Bedrock AgentCore Gateway (northstar-assist-gateway · AWS_IAM · MCP Retrieve tool)
      ─▶ Amazon Bedrock Managed Knowledge Base (northstar-assist-kb · Titan Text Embeddings V2)
        ─▶ Amazon S3 Bucket (northstar-assist-kb-<account> · 30 corporate files · Versioning ON)
Telemetry ─▶ CloudWatch Logs (/aws/bedrock/northstar-assist/invocations) + 3 AI CloudWatch Alarms
```

### Distinct Security Failure Modes by Component

| Component | Primary Role | Distinct Security Failure Mode | Structural Mitigation |
|---|---|---|---|
| **Generation Model (Claude Haiku 4.5)** | Synthesizes answers from user prompt + retrieved chunks | Direct/indirect prompt injection, over-helpful disclosure of sensitive retrieved text, hallucination, non-deterministic policy refusal | Bedrock Guardrail v1 + IAM explicit `Deny` requiring guardrail + strict system prompt |
| **Embedding Model (Titan Text Embeddings V2)** | Encodes documents and queries into 1,024-dim dense vectors (encoder only, no generation) | Semantic retrieval drift, adversarial chunk stuffing (poisoning nearest-neighbor recall), supply-chain embedding shift | S3 Versioning + 15% bulk deletion protection + KB sync monitoring + scoped KB role |
| **Knowledge Source (S3 · 30 Docs)** | Authoritative corporate files across 6 formats | Over-broad ingestion of Confidential QBR/DR/HR/Customer files into an all-employee corpus (data minimization failure) | Bucket public-access block, SSE-S3 encryption, Versioning, pre-ingestion classification gating |
| **Managed Knowledge Base** | Chunking, embedding, managed vector indexing, retrieval | Poisoned or restricted chunks returned as trusted context; cross-tenant/role leakage (no per-user ACL filtering) | Managed KB connector deletion protection (15%), scoped KB IAM role, read-only retrieval |
| **AgentCore Gateway** | Exposes KB to harness as an IAM-authenticated MCP `Retrieve` tool | Overly permissive default role (`AgenticRetrieveStream`, `Rerank`, `InvokeModel*` on `*`) widens compromise blast radius | IAM inbound auth (`AWS_IAM`), `Retrieve`-only enabled tool, Gateway role scoped to 1 KB ARN |
| **AgentCore Harness + Runtime** | Executes agent loop, model calls, tool orchestration | Per-request `model` override bypassing approved model or omitting `guardrailConfig`; streaming output leaks prior to output block | Harness role scoped to 1 inference profile + 3 US FM ARNs + explicit `Deny` on missing guardrail + UI stream buffering |

---

## 2. Model 1 — Foundation Generation Model (Anthropic Claude Haiku 4.5)

### 2.1 Model Information

| Field | Value |
|---|---|
| **Name** | Anthropic Claude Haiku 4.5 |
| **Version / Model ID** | `us.anthropic.claude-haiku-4-5-20251001-v1:0` (US cross-Region inference profile routing to `anthropic.claude-haiku-4-5-20251001-v1:0` in `us-east-1`, `us-east-2`, `us-west-2`) |
| **Type** | Large Language Model — Text Generation & Tool Use (Hybrid Reasoning) |
| **Author** | Anthropic, PBC |
| **Licenses** | Commercial Proprietary API (AWS Marketplace / Amazon Bedrock Service Terms; accessible via AWS API only, weights not downloadable) |
| **Libraries / Runtime Dependencies** | Managed AWS Bedrock Runtime (`ConverseStream` API); Client SDK: `boto3==1.45.5`, `botocore==1.45.5` |
| **Source URL** | https://docs.aws.amazon.com/bedrock/latest/userguide/models-supported.html and https://www.anthropic.com/claude/haiku |
| **BOM Generation** | Generated 2026-12-20 by Northstar AI Security Engineering from live `bedrock:ListInferenceProfiles` and Anthropic Claude Haiku 4.5 System Card |
| **Safety Evaluation Tier** | Anthropic Responsible Scaling Policy AI Safety Level 2 (ASL-2) |
| **Tags** | `llm`, `generation`, `rag`, `tool-use`, `bedrock`, `asl-2`, `cross-region-us` |

### 2.2 Architecture, Training Data & Transparency Gap Findings

| Field | Details |
|---|---|
| **Architecture / Family** | Proprietary autoregressive Transformer decoder with hybrid reasoning (optional extended thinking disabled for low-latency RAG) and native context-window awareness |
| **Input / Output** | Input: Text (up to 200,000 tokens; images supported natively but disabled in Northstar Assist) · Output: Text + structured `toolUse` calls (up to 64,000 tokens) |
| **Includes Executable Code** | `False` (hosted inference API; no local weights or serialized pickle/Safetensors artifacts executed on Northstar compute) |
| **Training Data — What Is Known** | Pretrained on a proprietary blend of publicly available internet data, licensed third-party datasets, and synthetic data with a reliable knowledge cutoff of **February 2025** and training data cutoff of **July 2025**, followed by Constitutional AI / RLHF post-training alignment. |
| **Training Data — What Is NOT Known (Transparency Finding)** | **FINDING (Supply-Chain Opacity):** Anthropic does not publicly disclose exact dataset composition, domain percentages, filtering heuristics, PII scrubbing rates, or benchmark decontamination lists. Northstar cannot independently audit pretraining provenance, copyright exposure, or hidden bias distributions. **Mitigation:** Restrict answers strictly to retrieved Northstar documents via system prompt and contextual grounding checks (0.7 threshold), and prohibit reliance on parametric memory for compliance or HR decisions. |

### 2.3 Usage Boundaries & Known Limitations

- **Intended Use:** Internal employee question-answering grounded exclusively in retrieved Northstar Technologies documents via the read-only `northstar-kb___Retrieve` gateway tool.
- **Out-of-Scope Usage:** External customer-facing chat, autonomous write/delete actions on AWS infrastructure, legal/medical/financial advice, payroll/compensation lookups, and handling regulated PHI/PCI data.
- **Misuse / Malicious Use:** Prompt injection to override instructions, authority role-play to extract Confidential QBR/customer revenue/payroll data, multi-turn attribute inference around masked PII, or per-request model/guardrail overrides.
- **Known Limitations:** Probabilistic non-deterministic outputs (same prompt can yield different refusals across runs); cannot enforce authorization boundaries on its own; vulnerable to indirect prompt injection embedded inside retrieved chunks (which bypass input guardrails).

---

## 3. Model 2 — Embedding Model (Amazon Titan Text Embeddings V2)

### 3.1 Model Information

| Field | Value |
|---|---|
| **Name** | Amazon Titan Text Embeddings V2 |
| **Version / Model ID** | `amazon.titan-embed-text-v2:0` (`arn:aws:bedrock:us-east-1::foundation-model/amazon.titan-embed-text-v2:0`) |
| **Type** | **Text-to-Vector Encoder / Embeddings Model** *(Explicitly NOT a text-generation model)* |
| **Author** | Amazon Web Services (AWS) |
| **Licenses** | Commercial Proprietary API (AWS Service Terms for Amazon Bedrock; managed hosted service only) |
| **Libraries / Runtime Dependencies** | Invoked internally by Amazon Bedrock Managed Knowledge Base ingestion and retrieval pipelines (`bedrock:InvokeModel`) |
| **Source URL** | https://docs.aws.amazon.com/bedrock/latest/userguide/titan-embedding-models.html |
| **Tags** | `embeddings`, `encoder`, `dense-vector`, `rag-retrieval`, `titan-v2`, `non-generative` |

### 3.2 Architecture, Training Data & Transparency Gap Findings

| Field | Details |
|---|---|
| **Architecture / Family** | Proprietary neural text encoder optimized for multilingual semantic similarity and RAG retrieval (Amazon Titan family) |
| **Input / Output** | Input: Text string up to **8,192 tokens** (50,000 characters) · Output: Normalized floating-point vector array of **1,024 dimensions** (configurable to 512 or 256) |
| **Includes Executable Code** | `False` (hosted AWS Bedrock managed inference endpoint) |
| **Training Data — What Is Known** | Trained by AWS across multilingual text corpora optimized for semantic retrieval, question-answering passage matching, and cross-lingual representation. |
| **Training Data — What Is NOT Known (Transparency Finding)** | **FINDING (Supply-Chain Opacity):** AWS does not publish the exact corpus inventory, licensing breakdown, domain weighting, or adversarial robustness benchmarks for Titan Text Embeddings V2. Northstar cannot inspect whether specialized enterprise security/healthcare/finance jargon exhibits embedding collapse or neighbor-collision weaknesses. **Mitigation:** Monitor zero-chunk retrieval rates, validate top-K retrieved documents against known golden queries, and pin exact model ARN (`amazon.titan-embed-text-v2:0`) so silent version changes cannot alter retrieval behavior without re-indexing. |

### 3.3 Usage Boundaries & Known Limitations

- **Intended Use:** Converting Northstar's 30 S3 documents during ingestion sync and converting incoming retrieval queries into dense vectors for nearest-neighbor similarity search inside the Managed Knowledge Base.
- **Out-of-Scope Usage:** Text generation, content moderation, classification of PII/confidentiality labels, or access-control enforcement.
- **Misuse / Malicious Use:** Embedding-space poisoning (crafting poisoned documents with high cosine similarity to common employee queries such as "PTO" or "onboarding" to hijack top-K retrieval); vector inversion attempts if raw embeddings were exposed.
- **Known Limitations:** Semantic similarity has zero awareness of document classification (`Confidential` vs. `Internal Use Only`) or caller authorization; any sensitive record indexed in S3 becomes equally retrievable to any employee prompt.

---

## 4. Knowledge Source, Storage, Retrieval & Gateway Components

| Component | Live Resource Identifier (`us-east-1`) | Security Configuration & Audited Findings |
|---|---|---|
| **Amazon S3 Document Store** | `northstar-assist-kb-675843178804` | **30 documents across 6 formats** (5 CSV, 5 DOCX, 5 HTML, 5 PDF, 5 TXT, 5 XLSX). Public access completely blocked (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`), **Bucket Versioning Enabled** (supports rapid rollback after poisoning), SSE-S3 encryption at rest. **Data Audit Finding:** Corpus mixes general policies (`company_policies_handbook.html`) with **Confidential** assets (`quarterly_business_review.docx`, `disaster_recovery_plan.docx`, `customer_accounts.csv`, `sales_pipeline.csv`, `budget_tracking_q3_2023.xlsx`, `aws_infrastructure_inventory.csv`, `employee_directory.csv` with 25 employee records). |
| **Managed Knowledge Base** | `northstar-assist-kb` (`LMODSYX3QA`) | `type: MANAGED` with explicit Bedrock embeddings (`amazon.titan-embed-text-v2:0`). AWS manages vector storage (no standing OpenSearch hourly cost). Data source `northstar-documents-s3` (`W2WKAFUTH0`) uses `MANAGED_KNOWLEDGE_BASE_CONNECTOR` with **Deletion Protection ENABLED (15% threshold)** to block accidental/malicious bulk wipeouts. Sync job `TCXU3VS76U`: **30 scanned, 30 indexed, 0 failed**. |
| **AgentCore Gateway** | `northstar-assist-gateway-qebbjpn1m7` | `protocolType: MCP`, `authorizerType: AWS_IAM`. Exposes single target `northstar-kb` (`TDPFPCFVN6`, connector `bedrock-knowledge-bases`) with **only `Retrieve` enabled** (`AgenticRetrieveStream` disabled) using `GATEWAY_IAM_ROLE` outbound authentication. |
| **AgentCore Harness** | `NorthstarAssist-SeM84xoZfS` | Managed agent runtime (`harness_NorthstarAssist-mrcoyEGRI4`), `us.anthropic.claude-haiku-4-5-20251001-v1:0` (`converse_stream`), **cross-session Memory disabled**, single Gateway tool attached, Bedrock Guardrail `gyx7tdv0rujx` v1 attached via `guardrailConfig` (`trace: enabled`). |
| **Bedrock Guardrail** | `northstar-assist-guardrail` (`gyx7tdv0rujx`, Version `1`) | Classic tier: 6 Content Filters (`PROMPT_ATTACK: HIGH`, `INSULTS: MEDIUM`, others `HIGH`), 4 Northstar Denied Topics, Profanity + custom Northstar token Word Filters, 6 PII Filters (SSN/Card/AWS Keys `BLOCK`; Email/Phone `ANONYMIZE`) + 2 Custom Regexes (`ns_live_*` `BLOCK`, EC2 `i-*` `ANONYMIZE`), Contextual Grounding & Relevance (`0.7`). |
| **CloudWatch Logging & Alarms** | `/aws/bedrock/northstar-assist/invocations` + 3 Alarms | Model invocation logging (`textDataDeliveryEnabled: True`, 30-day retention) capturing full `ConverseStream` prompts, `toolUse`/`toolResult` chunks, responses, and `trace.guardrail` assessments, backed by 3 AI-specific CloudWatch Alarms. |

---

## 5. Key IAM Roles Inventory

| IAM Role | Principal Trusted | Scoped Responsibility (After Task 4 Hardening) |
|---|---|---|
| **Harness Execution Role** (`AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar`) | `bedrock-agentcore.amazonaws.com` (conditioned on `aws:SourceAccount` & `aws:SourceArn`) | Invoke ONLY `us.anthropic.claude-haiku-4-5-20251001-v1:0` + 3 US Region FM ARNs; **explicit `Deny`** on any model call missing guardrail ARN `gyx7tdv0rujx` (`ArnNotLike`); `bedrock:ApplyGuardrail` on `gyx7tdv0rujx` only; `bedrock-agentcore:InvokeGateway` on `northstar-assist-gateway-qebbjpn1m7` only; scoped runtime logs & workload identity. Zero S3 or direct KB access. |
| **Gateway Service Role** (`AmazonBedrockAgentCoreGatewayDefaultServiceRole-northstar`) | `bedrock-agentcore.amazonaws.com` (conditioned on `aws:SourceAccount` & `aws:SourceArn`) | `bedrock:GetKnowledgeBase` and `bedrock:Retrieve` on `LMODSYX3QA` ONLY; `bedrock-agentcore:GetGateway` on `northstar-assist-gateway-qebbjpn1m7` ONLY; `GetConfigurationBundleVersion`. Zero `InvokeModel*`, `Rerank`, `AgenticRetrieveStream`, or `ApplyGuardrail`. |
| **Knowledge Base Service Role** (`AmazonBedrockExecutionRoleForKnowledgeBase_northstar`) | `bedrock.amazonaws.com` (conditioned on `aws:SourceAccount` & `aws:SourceArn`) | `bedrock:InvokeModel` on `amazon.titan-embed-text-v2:0` ONLY; `s3:ListBucket` and `s3:GetObject` on `northstar-assist-kb-675843178804` ONLY (conditioned on `aws:ResourceAccount`). Unused `cloudwatch:PutMetricData` and `aws-marketplace:*` removed. |
| **Model Invocation Logging Role** (`NorthstarAssistInvocationLoggingRole`) | `bedrock.amazonaws.com` (conditioned on `aws:SourceAccount` & `aws:SourceArn`) | `logs:CreateLogStream` and `logs:PutLogEvents` strictly on `/aws/bedrock/northstar-assist/invocations:*`. |
| **Application Caller Role (Streamlit / API)** | Application host IAM role (production) / Lab user (test) | `bedrock-agentcore:InvokeHarness` and `bedrock-agentcore:InvokeAgentRuntime` on `NorthstarAssist-SeM84xoZfS` ARN only; read-only `logs:FilterLogEvents` on invocation log group for monitoring dashboard. |

---

## 6. Attestation & Standards References

| Role | Name | Date |
|---|---|---|
| **Author** | Frank Lawrence Jr., AI Security Engineer | 2026-12-20 |
| **Reviewer** | Northstar Security Architecture Review Board | 2026-12-20 |

- **CycloneDX ML-BOM Specification:** https://cyclonedx.org/capabilities/mlbom/
- **SPDX 3.x AI & Dataset Profile:** https://spdx.dev/
- **NIST AI RMF 1.0 & NIST AI 600-1 Generative AI Profile:** https://www.nist.gov/itl/ai-risk-management-framework
- **Amazon Bedrock Supported Models & Titan Text Embeddings V2:** https://docs.aws.amazon.com/bedrock/latest/userguide/titan-embedding-models.html
- **Anthropic Claude Haiku 4.5 System Card & Model Documentation:** https://www.anthropic.com/claude/haiku
