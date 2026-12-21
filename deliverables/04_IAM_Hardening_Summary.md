# Northstar Assist — IAM Hardening Summary (Task 4)

> **AWS Account / Region:** `675843178804` · `us-east-1`  
> **Live Before/After JSON Artifacts:** `deliverables/iam_policies/*_before.json` and `deliverables/iam_policies/*_after.json`  
> **Verification Status:** Applied live to all 3 Northstar Assist IAM roles, validated with automated policy tests (`tests/test_security_controls.py`), and proven live against unapproved model & guardrail-bypass override calls (`T14A`, `T14B`).

---

## 1. Executive Summary & Blast-Radius Comparison

AWS Bedrock AgentCore spreads execution across three distinct IAM service roles — one per architectural hop. Baseline/console default policies prioritize developer convenience with broad wildcards (`foundation-model/*`, `bedrock:*` account-wide grants, unused tools, and wildcard KB/guardrail resources).

| Attack Scenario on Compromised Role | Original Baseline Policies | Hardened Least-Privilege Policies |
|---|---|---|
| **Swap harness to unapproved/expensive model via per-request `model` override** | **SUCCEEDS** (proven live in Baseline Test 3 with `us.amazon.nova-2-lite-v1:0`) | **DENIED (`AccessDeniedException`)** — Harness role allows ONLY `us.anthropic.claude-haiku-4-5-20251001-v1:0` and its 3 US Region FM ARNs (`T14A`) |
| **Omit `guardrailConfig` in per-request `InvokeHarness` call to bypass safety filters** | **SUCCEEDS** — Guardrail on harness is only a default; no IAM enforcement | **DENIED (`AccessDeniedException`)** — Explicit `Deny` (`RequireNorthstarGuardrail`) using `ArnNotLike` on `bedrock:GuardrailIdentifier` blocks any unguarded call (`T14B`) |
| **Pivot to unused AgentCore tools (Browser, Code Interpreter, Memory, EFS)** | **ALLOWED** — Baseline included `StartBrowserSession`, `StartCodeInterpreterSession`, `RetrieveMemoryRecords`, `elasticfilesystem:ClientWrite` on `*` | **DENIED** — All unused tool, Memory, EFS, and CloudWatch statements completely removed |
| **Use Gateway role to invoke LLMs, rerankers, or query other Knowledge Bases** | **ALLOWED** — Baseline granted `bedrock:InvokeModel*`, `AgenticRetrieveStream`, `Rerank`, `ApplyGuardrail` on `*` | **DENIED** — Gateway role limited strictly to `bedrock:GetKnowledgeBase` and `bedrock:Retrieve` on `knowledge-base/LMODSYX3QA` only |
| **Use KB Sync role to subscribe/unsubscribe AWS Marketplace models** | **ALLOWED** — Baseline granted `aws-marketplace:Subscribe/Unsubscribe` and `cloudwatch:PutMetricData` on `*` | **DENIED** — KB role limited strictly to `Titan Text Embeddings V2` + read-only S3 access on `northstar-assist-kb-675843178804` |

---

## 2. Role-by-Role Before vs. After Comparison & Rationale

### 2.1 Harness Execution Role (`AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar`)

| Permission Area | Original (Before) | Hardened (After) | Security Rationale |
|---|---|---|---|
| **Model Invocation** | `bedrock:InvokeModel*` on `arn:aws:bedrock:*::foundation-model/*` and `arn:aws:bedrock:us-east-1:675843178804:*` | `bedrock:InvokeModel`, `bedrock:InvokeModelWithResponseStream` scoped strictly to `inference-profile/us.anthropic.claude-haiku-4-5-20251001-v1:0` + `anthropic.claude-haiku-4-5-20251001-v1:0` in `us-east-1`, `us-east-2`, `us-west-2` | Cross-Region US inference profiles require naming both the inference profile ARN and each routed regional foundation model ARN. Eliminates access to all other Bedrock models and prevents per-request model-swap abuse. |
| **Guardrail Enforcement** | Missing (`bedrock:ApplyGuardrail` absent; no `Deny` enforcement) | Added `Allow` on `bedrock:ApplyGuardrail` scoped to `guardrail/gyx7tdv0rujx` **AND** explicit **`Deny`** (`RequireNorthstarGuardrail`) blocking `bedrock:InvokeModel*` when `bedrock:GuardrailIdentifier` fails `ArnNotLike` against `gyx7tdv0rujx` / `gyx7tdv0rujx:*` | `InvokeHarness` has no caller condition keys to block per-request overrides. Enforcing the guardrail ARN via `ArnNotLike` (the ARN operator required by IAM Access Analyzer) makes guardrail bypass impossible at the AWS infrastructure layer. |
| **Gateway Invocation** | `bedrock-agentcore:InvokeGateway` on `*` | `bedrock-agentcore:InvokeGateway` on `arn:aws:bedrock-agentcore:us-east-1:675843178804:gateway/northstar-assist-gateway-qebbjpn1m7` only | Prevents the harness from pivoting to any other gateway in the account. |
| **Unused AgentCore & Storage Services** | `StartBrowserSession`, `StartCodeInterpreterSession`, `CreateEvent`, `RetrieveMemoryRecords`, `elasticfilesystem:ClientMount/Write`, `cloudwatch:PutMetricData` on `*` | **Removed completely** | Northstar Assist configures none of these features; removing them collapses attack surface and prevents data exfiltration or unauthorized code execution. |
| **Runtime Logs & Workload Identity** | Logs on `/aws/bedrock-agentcore/runtimes/*`; Workload tokens on `*` | Scoped strictly to `log-group:/aws/bedrock-agentcore/runtimes/harness_NorthstarAssist-*` and `workload-identity/harness_NorthstarAssist-*` | Prevents cross-harness log tampering or token theft. |
| **Runtime Auth & Tracing (Justified Wildcards)** | Same actions on `*` | Kept ONLY `ecr:GetAuthorizationToken`, `ecr-public:GetAuthorizationToken`, `sts:GetServiceBearerToken`, `xray:PutTraceSegments`, `xray:PutTelemetryRecords` on `*`; ECR image pulls scoped to `arn:aws:ecr:us-east-1:*:repository/harness-*` | **Explicit Wildcard Justification:** AWS IAM does not support resource-level ARNs for ECR/STS authorization token exchange or X-Ray segment submission; these 5 actions require `Resource: "*"` by AWS API design for the managed AgentCore MicroVM runtime. |

### 2.2 Gateway Service Role (`AmazonBedrockAgentCoreGatewayDefaultServiceRole-northstar`)

| Permission Area | Original (Before) | Hardened (After) | Security Rationale |
|---|---|---|---|
| **Knowledge Base Access** | `GetKnowledgeBase`, `Retrieve`, `AgenticRetrieveStream`, `Rerank` on `*` | `bedrock:GetKnowledgeBase` and `bedrock:Retrieve` scoped strictly to `arn:aws:bedrock:us-east-1:675843178804:knowledge-base/LMODSYX3QA` | Northstar Gateway uses Standard `Retrieve` only on one KB. Eliminates access to other KBs, rerankers, and agentic retrieval endpoints. |
| **Model & Guardrail Invocation** | `bedrock:InvokeModel*`, `GetInferenceProfile`, `ApplyGuardrail` on `foundation-model/*`, account `*`, `guardrail/*` | **Removed completely** | The Gateway only retrieves chunks; it never invokes foundation models or guardrails. |
| **Gateway Control Read** | `GetGateway`, `GetConfigurationBundleVersion`, `GetWorkloadAccessToken` on `bedrock-agentcore:us-east-1:675843178804:*` | `bedrock-agentcore:GetGateway` scoped to `gateway/northstar-assist-gateway-qebbjpn1m7` + `GetConfigurationBundleVersion` on `configuration-bundle/*`; removed `GetWorkloadAccessToken` | Limits control-plane reads strictly to Northstar's own gateway. |

### 2.3 Knowledge Base Service Role (`AmazonBedrockExecutionRoleForKnowledgeBase_northstar`)

| Permission Area | Original (Before) | Hardened (After) | Security Rationale |
|---|---|---|---|
| **Embedding Model** | `bedrock:InvokeModel` on `amazon.titan-embed-text-v2:0` | Unchanged (already exact ARN) | Pins the exact encoder model; prevents silent model switching. |
| **S3 Corpus Read** | `s3:ListBucket` & `s3:GetObject` on `northstar-assist-kb-675843178804` with `aws:ResourceAccount` condition | Unchanged (read-only, zero `PutObject`/`DeleteObject`) | Confused-deputy protection via `aws:ResourceAccount`; read-only guarantees KB cannot alter source documents. |
| **Unused Marketplace & CloudWatch** | `cloudwatch:PutMetricData`, `aws-marketplace:Subscribe`, `ViewSubscriptions`, `Unsubscribe` on `*` | **Removed completely** | Eliminates unnecessary wildcard actions and prevents unauthorized AWS Marketplace subscription changes. |

---

## 3. Exact Scoped Policy Excerpts (Verified Live from AWS IAM)

Full before/after JSON files are stored in `deliverables/iam_policies/`:
- `harness_execution_role_before.json` → `harness_execution_role_after.json`
- `gateway_service_role_before.json` → `gateway_service_role_after.json`
- `kb_service_role_before.json` → `kb_service_role_after.json`

Key guardrail-enforcement statement verified live on `AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar`:

```json
{
  "Sid": "RequireNorthstarGuardrail",
  "Effect": "Deny",
  "Action": [
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream"
  ],
  "Resource": "*",
  "Condition": {
    "ArnNotLike": {
      "bedrock:GuardrailIdentifier": [
        "arn:aws:bedrock:us-east-1:675843178804:guardrail/gyx7tdv0rujx",
        "arn:aws:bedrock:us-east-1:675843178804:guardrail/gyx7tdv0rujx:*"
      ]
    }
  }
}
```
