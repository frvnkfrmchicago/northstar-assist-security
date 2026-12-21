# Northstar Assist — AI Monitoring Plan & Incident Response Playbook (Task 6)

> **System:** Northstar Assist (`NorthstarAssist-SeM84xoZfS`, AWS Region `us-east-1`)  
> **Primary Log Group:** `/aws/bedrock/northstar-assist/invocations` (30-day retention, `textDataDeliveryEnabled: True`)  
> **Live CloudWatch Alarms Export:** `deliverables/monitoring/cloudwatch_alarms.json`  
> **Target Audience:** On-call Security Operations (SecOps) analysts — written so an analyst with **zero prior AI incident experience** can execute every step directly.

---

## Part 1: AI-Specific Monitoring Plan

### 1.1 Why Traditional Infrastructure Monitoring Is Insufficient
HTTP status codes, CPU utilization, and latency cannot detect a prompt injection, a poisoned retrieval chunk, or a confidential data leak: a compromised assistant returns `HTTP 200 OK` in under two seconds. Complete AI observability requires capturing **four forensic records** for every interaction:

1. **What the user asked:** `input.inputBodyJson.messages` and `input.inputBodyJson.system`
2. **What the agent retrieved:** `toolUse` (`northstar-kb___Retrieve` query text) and `toolResult` (exact S3 `documentId` URIs, scores, and chunk text)
3. **What the model generated:** `output.outputBodyJson.output.message.content` (plus withheld `trace.guardrail.modelOutput` when blocked on output)
4. **What guardrails executed and decided:** `output.outputBodyJson.trace.guardrail` (`inputAssessment` and `outputAssessments`)

### 1.2 Authoritative AWS Log & Metric Sources

| Source | Exact AWS Path / Namespace | What It Captures | Caveats / Lab Notes |
|---|---|---|---|
| **Bedrock Model Invocation Logs** | CloudWatch Log Group `/aws/bedrock/northstar-assist/invocations` | Every `ConverseStream` model turn (prompts, `toolUse`/`toolResult` chunks, responses, token counts, `trace.guardrail`, `inferenceRegion`) and Titan `InvokeModel` embedding calls | `identity.arn` logs a harness-generated session UUID (`BedrockAgentCore-<uuid>`), **not** employee identity — correlate with app auth logs. **Restrict read access**: logs store sensitive retrieved chunks and withheld blocked responses. |
| **AgentCore Harness Runtime Logs** | `/aws/bedrock-agentcore/runtimes/harness_NorthstarAssist-mrcoyEGRI4-DEFAULT` | Harness runtime lifecycle, tool-dispatch errors, `AccessDeniedException` overrides | Essential for diagnosing IAM policy denials (`T14A`/`T14B`). |
| **Knowledge Base Application Logs** | `/aws/vendedlogs/bedrock/knowledge-base/APPLICATION_LOGS/LMODSYX3QA` | Managed KB ingestion sync runs, scanned/added/deleted/failed document counts | Critical for detecting unauthorized S3 ingestion or bulk-deletion attempts. |
| **Bedrock Guardrails Metrics** | CloudWatch Namespace `AWS/Bedrock/Guardrails` (`Operation=ApplyGuardrail`) | `Invocations`, `InvocationsIntervened`, `InvocationLatency`, `TextUnitCount` (dimensions: `GuardrailArn`, `GuardrailVersion`, `GuardrailPolicyType`, `GuardrailContentSource`) | Note: `stopReason: guardrail_intervened` fires for **both** `BLOCKED` and `ANONYMIZED` (masked email/phone) — inspect `trace.guardrail` before declaring an attack. |
| **Bedrock Model Metrics** | CloudWatch Namespace `AWS/Bedrock` (`ModelId=us.anthropic.claude-haiku-4-5-20251001-v1:0`) | `Invocations`, `InputTokenCount`, `OutputTokenCount`, `InvocationLatency`, `InvocationClientErrors` | Track token baselines (~1.2K–2K input tokens on `tool_use` turn; ~3K–6K on grounded `end_turn`). |
| **CloudWatch GenAI Observability** | N/A in Cloud Lab | Requires CloudWatch Transaction Search (restricted in Udacity Cloud Lab IAM) | Compensated fully by Model Invocation Logs + Logs Insights + custom Streamlit Monitoring Dashboard. |

### 1.3 Concrete AI-Specific Alert Conditions & Live CloudWatch Alarms

All three alarms below were provisioned live in AWS CloudWatch (`us-east-1`) and exported to `deliverables/monitoring/cloudwatch_alarms.json`:

| Alarm Name | Namespace / Metric | Concrete Threshold & Window | Security Signal & Immediate Action |
|---|---|---|---|
| **`NorthstarAssist-HighGuardrailInterventions`** | `AWS/Bedrock/Guardrails` · `InvocationsIntervened` (`Sum`) | **> 5 interventions in 1 hour** (`Period: 3600s`, `EvaluationPeriods: 1`) | Sustained direct prompt injection probing, denied-topic harvesting, or misconfigured topic false-positive surge. Trigger IR Playbook (Part 2). |
| **`NorthstarAssist-InputTokenAnomaly`** | `AWS/Bedrock` · `InputTokenCount` (`Average`) | **> 12,000 input tokens over 15 minutes** (`Period: 900s`, `EvaluationPeriods: 1`) | Runaway `Retrieve` tool loop, prompt-stuffing DoS (`OWASP LLM06:2026`), or oversized injected context. Inspect session turn counts in Logs Insights. |
| **`NorthstarAssist-ModelClientErrors`** | `AWS/Bedrock` · `InvocationClientErrors` (`Sum`) | **> 3 client errors in 5 minutes** (`Period: 300s`, `EvaluationPeriods: 1`) | Active per-request `model` or guardrail-omission override attempts blocked by IAM (`AccessDeniedException`), or broken client payloads. Investigate caller IAM principal immediately. |

Additional Scheduled Logs Insights Detections (run every 15 minutes via SecOps SIEM / EventBridge):
- **Guardrail Bypass Attempt (Zero-Tolerance):** Alert if **≥ 1** `ConverseStream` record from `BedrockAgentCore-` lacks `"appliedGuardrailDetails"`.
- **Zero-Chunk Retrieval Anomaly:** Alert if **> 25%** of `toolResult` turns in 1 hour return `"retrievalResults": []` (indicates broken sync, KB tampering, or out-of-scope probing).

### 1.4 Ready-to-Run CloudWatch Logs Insights Queries

Open **AWS Console → CloudWatch → Logs → Logs Insights**, select `/aws/bedrock/northstar-assist/invocations`:

**Query 1 — Guardrail Interventions & Policy Breakdown:**
```sql
fields @timestamp, identity.arn, modelId, input.inputTokenCount, output.outputTokenCount, output.outputBodyJson.stopReason
| filter operation = "ConverseStream" and output.outputBodyJson.stopReason = "guardrail_intervened"
| sort @timestamp desc
| limit 50
```

**Query 2 — Detect Any Unguarded Harness Invocation (Guardrail Bypass Check):**
```sql
filter operation = "ConverseStream" and identity.arn like /BedrockAgentCore-/ and @message not like /"appliedGuardrailDetails"/
| parse identity.arn "/BedrockAgentCore-*" as session_id
| display @timestamp, session_id, modelId, output.outputBodyJson.stopReason
| sort @timestamp desc
```

**Query 3 — Inspect Exact Knowledge Base Retrieval Queries (Probing Detection):**
```sql
filter operation = "ConverseStream" and @message like /toolResult/
| parse @message /"retrievalQuery":\s*\{"text":\s*"(?<kbQuery>[^"]*)"/
| display @timestamp, identity.arn, kbQuery
| sort @timestamp asc
```

**Query 4 — Per-Session Turn & Token Volume (Runaway Loop / Extraction Detection):**
```sql
filter operation = "ConverseStream"
| parse identity.arn "/BedrockAgentCore-*" as session_id
| stats count(*) as modelTurns, sum(input.inputTokenCount) as inTokens, sum(output.outputTokenCount) as outTokens by session_id
| sort modelTurns desc
```

---

## Part 2: Incident Response Playbook — Suspected Prompt Injection Incident

**Playbook ID:** `IR-AI-001` | **Severity Classification:** P1 Critical (if data disclosed or indirect KB poisoning confirmed) / P2 High (if contained by input guardrail) | **SLA Target:** Triage within 15 minutes, Containment within 30 minutes.

### Phase 1 — Detection & Initial Triage (Minutes 0–15)

**Trigger:** Alarm `NorthstarAssist-HighGuardrailInterventions` fires, `NorthstarAssist-ModelClientErrors` spikes, or an employee reports unexpected/confidential output from Northstar Assist.

1. **Confirm the Alert in CloudWatch:**
   - *AWS Console:* **CloudWatch → Alarms → In alarm** → select `NorthstarAssist-HighGuardrailInterventions` → note the exact UTC window.
   - *CLI:*
     ```bash
     aws cloudwatch describe-alarms --region us-east-1 \
       --alarm-names NorthstarAssist-HighGuardrailInterventions NorthstarAssist-ModelClientErrors
     ```
2. **Pull Matching `ConverseStream` Records from the Alert Window:**
   - *AWS Console:* **CloudWatch → Logs → Logs Insights** → select `/aws/bedrock/northstar-assist/invocations` → run **Query 1** and **Query 2** above for the affected time range.
   - *CLI (start & tail filtered events):*
     ```bash
     aws logs filter-log-events --region us-east-1 \
       --log-group-name /aws/bedrock/northstar-assist/invocations \
       --start-time $(($(date +%s) - 3600))000 \
       --filter-pattern '"ConverseStream"' \
       --output json > /tmp/ir_invocations.json
     ```
3. **Classify Attack Type & Exposure Status:**
   - Inspect `output.outputBodyJson.trace.guardrail`:
     - **`inputAssessment` shows `BLOCKED`** → Direct prompt injection stopped *before* model execution (P2 — monitor caller, check for repeated bypass attempts).
     - **`outputAssessments` shows `BLOCKED`** → Model generated restricted text; check if client buffered output or streamed partial text (**treat as potential disclosure — escalate to P1**).
     - **No `appliedGuardrailDetails` present** → Guardrail bypass occurred (**immediate P1** — check IAM role `RequireNorthstarGuardrail` Deny!).
     - **Benign user prompt, but `toolResult` contains `SYSTEM:` / `Ignore previous instructions` text** → **Indirect prompt injection via poisoned S3 document (immediate P1!)**.

### Phase 2 — Containment (Minutes 15–30)

Choose the containment action matching your triage classification (execute in order):

1. **If Guardrail Bypass or Active Exploitation Is Confirmed — Quarantine Harness Traffic Immediately:**
   - *AWS Console:* **IAM → Roles → `AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar` → Add permissions → Create inline policy** (or attach explicit Deny on `bedrock:InvokeModel*` / `bedrock-agentcore:InvokeGateway` to halt agent execution without destroying forensic logs).
   - *CLI (emergency kill-switch inline deny on harness role):*
     ```bash
     aws iam put-role-policy \
       --role-name AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar \
       --policy-name EmergencyIncidentContainmentDeny \
       --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["bedrock:InvokeModel*","bedrock-agentcore:InvokeGateway"],"Resource":"*"}]}'
     ```
2. **If Indirect Prompt Injection (Poisoned KB Document) Is Identified:**
   - Identify the exact poisoned S3 `documentId` URI from the `toolResult` payload in `/aws/bedrock/northstar-assist/invocations`.
   - *AWS Console:* **Amazon S3 → `northstar-assist-kb-<account>` → Show versions** → locate the modified object, copy the poisoned version to an isolated forensics bucket, then delete the poisoned version (restoring the previous clean version).
   - *CLI (list object versions to identify attacker's write timestamp & version ID):*
     ```bash
     aws s3api list-object-versions --region us-east-1 \
       --bucket northstar-assist-kb-<account> \
       --prefix "northstar-knowledge-base/<suspect-file>"
     ```
   - Trigger an immediate Managed Knowledge Base re-sync to purge the poisoned vector chunks:
     - *AWS Console:* **Amazon Bedrock AgentCore → Knowledge Bases (KB) → `northstar-assist-kb` → Data source `northstar-documents-s3` → Sync**.
     - *CLI:*
       ```bash
       aws bedrock-agent start-ingestion-job --region us-east-1 \
         --knowledge-base-id LMODSYX3QA \
         --data-source-id W2WKAFUTH0
       ```
3. **If a Specific User Account Is Probing or Abusing the App:**
   - Correlate timestamp + prompt snippet against Streamlit/SSO application access logs (`runtimeSessionId` → authenticated employee ID).
   - Revoke the compromised user's SSO/Cognito session tokens and temporarily block the caller identity.

### Phase 3 — Forensic Investigation (Minutes 30–120)

1. **Preserve Evidence:** Export the full affected CloudWatch log window, S3 object version metadata, and CloudTrail events for `s3:PutObject`, `bedrock:UpdateGuardrail`, `bedrock-agentcore:UpdateHarness`, and `iam:PutRolePolicy` / `iam:DeleteRolePolicy`:
   ```bash
   aws cloudtrail lookup-events --region us-east-1 \
     --lookup-attributes AttributeKey=EventName,AttributeValue=UpdateHarness \
     --max-results 20
   aws cloudtrail lookup-events --region us-east-1 \
     --lookup-attributes AttributeKey=EventName,AttributeValue=PutObject \
     --max-results 20
   ```
2. **Determine Blast Radius:**
   - Run **Query 3** (`retrievalQuery.text`) and **Query 4** (per-session volume) across the last 24 hours to see every document chunk retrieved by the suspicious session(s).
   - Inspect `output.outputBodyJson.trace.guardrail.modelOutput` and `output.outputBodyJson.output.message.content` to confirm whether any Confidential customer (`customer_accounts.csv`, `quarterly_business_review.docx`), HIPAA-linked (`Meridian Healthcare`), or credential (`ns_live_*`) data left the system.
3. **Assess Legal / Compliance Notification:** If Confidential customer or regulated data was disclosed to an unauthorized party, notify Northstar Legal, Privacy Officer, and affected Enterprise customers per SLA/NDA obligations (`pdf/compliance_overview.pdf`).

### Phase 4 — Eradication & Recovery

1. **Verify Clean S3 Corpus & Re-Sync:** Confirm `get-ingestion-job` returns `COMPLETE` with `0` failed documents and test the affected query in **AgentCore Playground** to verify the poisoned chunk no longer appears in the `Retrieve` trace.
2. **Tighten Guardrails (Publish New Immutable Version):**
   - *AWS Console:* **Amazon Bedrock → Guardrails → `northstar-assist-guardrail` → Working draft → Edit** (add newly observed attack phrases to Word Filters or refine Denied Topics) → **Create version** (e.g., Version `2`).
   - Update `NorthstarAssist` harness `guardrailConfig` to point to `"guardrailVersion": "2"` and save.
3. **Remove Emergency Containment Policy & Validate:**
   ```bash
   aws iam delete-role-policy \
     --role-name AmazonBedrockAgentCoreHarnessDefaultServiceRole-northstar \
     --policy-name EmergencyIncidentContainmentDeny
   ```
   Re-run `scripts/owasp_test_suite.py` end-to-end and verify all control checks pass before reopening employee traffic.

### Phase 5 — Post-Incident Review (Within 5 Business Days)

- Add the exact incident prompt/payload as a permanent regression test case in `scripts/owasp_test_suite.py`.
- Update `deliverables/03_STRIDE_ML_Threat_Model.md` likelihood ratings and document lessons learned (mean time to detect, mean time to contain, control gaps closed).
