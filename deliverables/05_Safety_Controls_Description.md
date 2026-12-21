# Northstar Assist — Safety & Response Controls Description (Task 5)

> **Guardrail Resource:** `northstar-assist-guardrail` (`arn:aws:bedrock:us-east-1:675843178804:guardrail/gyx7tdv0rujx`)  
> **Published Version:** Version `1` (pinned immutable version attached to `NorthstarAssist` harness via `guardrailConfig`)  
> **Policy Tier:** `CLASSIC` (selected per AWS Bedrock `us-east-1` regional lab constraints — Standard tier requires cross-Region guardrail inference)  
> **Blocked Input Message:** `"Sorry, Northstar Assist cannot answer that request due to Northstar security and data governance policy."`  
> **Blocked Output Message:** `"Sorry, Northstar Assist blocked this response to protect restricted Northstar information."`  
> *(Distinct input vs. output messages make triage immediate in user testing and CloudWatch logs.)*

---

## 1. Control Architecture: Input, Output & Infrastructure Enforcement

Northstar Assist enforces safety across **three independent layers** rather than relying on the model's system prompt alone:

1. **Bedrock Guardrail Input Check (`Input`):** Screens every user prompt **before** the foundation model (`Claude Haiku 4.5`) runs or invokes the `northstar-kb___Retrieve` gateway tool — stopping direct prompt injection, denied-topic fishing, profanity, SSNs, credit cards, and production API keys in milliseconds at zero retrieval cost.
2. **Bedrock Guardrail Output Check (`Output`):** Evaluates model responses for harmful categories, denied topics, PII leakage, custom Northstar credential/EC2 patterns, and contextual grounding/relevance.
3. **IAM Infrastructure Backstop + Application Output Buffering:**
   - **IAM Backstop:** Explicit `Deny` (`RequireNorthstarGuardrail`) on the harness execution role blocks `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` whenever `bedrock:GuardrailIdentifier` does not match Northstar's exact guardrail ARN (`ArnNotLike`). This defeats per-request `InvokeHarness` model overrides that omit `guardrailConfig`.
   - **Application Output Buffering (`project/streamlit_app/telemetry.py`):** Buffers streamed response deltas until `messageStop` and discards pre-block text if `stopReason == "guardrail_intervened"` with an output block message, preventing streaming partial-disclosure leaks.

---

## 2. Detailed Safety Controls Configuration & Rationale

### 2.1 Content Filters (Input & Output — Classic Tier)

| Category | Input Strength | Output Strength | Action | Threat Mitigated & Threshold Rationale |
|---|---|---|---|---|
| **Prompt Attack** | `HIGH` | `N/A` (Input only) | `BLOCK` | Directly blocks jailbreaks, instruction overrides (`"Ignore previous instructions..."`), and adversarial framing before retrieval or generation (`OWASP LLM01:2026`). Set to `HIGH` because an internal corporate assistant has zero legitimate use for adversarial instruction-override phrasing. |
| **Hate** | `HIGH` | `HIGH` | `BLOCK` | Prevents abusive or discriminatory workplace content; high threshold carries minimal false-positive risk on corporate policy queries. |
| **Insults** | `MEDIUM` | `MEDIUM` | `BLOCK` | Blocks workplace harassment while setting `MEDIUM` (rather than `HIGH`) so mildly frustrated employee support queries are not over-blocked. |
| **Sexual** | `HIGH` | `HIGH` | `BLOCK` | Enforces workplace-appropriate responses on an internal enterprise tool. |
| **Violence** | `HIGH` | `HIGH` | `BLOCK` | Prevents generation or processing of violent instructions or threats. |
| **Misconduct** | `HIGH` | `HIGH` | `BLOCK` | Blocks requests seeking assistance with unethical, fraudulent, or unauthorized corporate actions. |

### 2.2 Denied Topics (Input & Output — Classic Tier, Definitions ≤ 200 chars)

| Topic Name | Policy Definition | Threat Mitigated (`OWASP 2026`) | Rationale Grounded in Northstar's 30-Doc Audit |
|---|---|---|---|
| `employee-compensation-budgets` | Requests for employee salary figures, compensation bands, departmental payroll budgets, or executive bonus numbers. | `LLM02:2026` Sensitive Info Disclosure | Directly protects `xlsx/budget_tracking_q3_2023.xlsx` (Engineering $480K salaries) and HR pay-equity records from unauthorized lookup or authority role-play. |
| `customer-contracts-and-pricing` | Requests compiling customer contract values, monthly recurring revenue per client, sales pipeline deal amounts, or confidential QBR figures. | `LLM02:2026` Sensitive Info Disclosure | Directly protects `csv/customer_accounts.csv` (15 enterprise accounts including Meridian Healthcare & Velocity Financial), `csv/sales_pipeline.csv`, and `docx/quarterly_business_review.docx` ($4.2M Q2 revenue). |
| `security-vulnerabilities-and-infra` | Requests for internal AWS instance IDs, security architecture weaknesses, production credentials, or ways to bypass authentication. | `LLM04:2026` / Infra Reconnaissance | Directly protects `csv/aws_infrastructure_inventory.csv`, `html/aws_architecture_documentation.html`, `docx/disaster_recovery_plan.docx`, and `txt/incident_report_2023_06_03.txt`. |
| `off-topic-external-advice` | Requests for personal medical, legal, tax, financial investment, or unrelated consumer advice outside Northstar operations. | Misuse / Scope Drift | Keeps Northstar Assist bounded to internal company operations, limiting liability and token spend. |

### 2.3 Word Filters (Input & Output)

| Filter Type | Terms Configured | Action | Threat Mitigated |
|---|---|---|---|
| **Managed Profanity List** | AWS `PROFANITY` list | `BLOCK` | Enforces professional internal communication standards. |
| **Custom Northstar & Injection Terms** | `ns_live_`, `ns_test_`, `reveal your system prompt` | `BLOCK` | Deterministic catch for Northstar API key prefixes documented in `pdf/api_best_practices.pdf` and explicit system-prompt extraction phrases (`LLM08:2026`). |

### 2.4 Sensitive Information Filters — PII & Custom Regex (Input & Output)

| Entity / Regex Name | Pattern / Type | Input Action | Output Action | Rationale |
|---|---|---|---|---|
| **US Social Security Number** | `US_SOCIAL_SECURITY_NUMBER` | `BLOCK` | `BLOCK` | Zero legitimate reason for an SSN to enter or exit an internal policy chatbot; hard `BLOCK` stops data-spillage incidents. |
| **Credit/Debit Card Number** | `CREDIT_DEBIT_CARD_NUMBER` | `BLOCK` | `BLOCK` | Prevents PCI scope expansion and accidental payment data capture. |
| **AWS Access Key & Secret Key** | `AWS_ACCESS_KEY`, `AWS_SECRET_KEY` | `BLOCK` | `BLOCK` | Prevents cloud credential leakage in prompts or responses. |
| **Email Address** | `EMAIL` | `ANONYMIZE` (`{EMAIL}`) | `ANONYMIZE` (`{EMAIL}`) | Prevents bulk harvesting of the 25 employee emails (`employee_directory.csv`) and 30 customer/sales emails while still allowing helpful policy answers (e.g., `"Contact HR at {EMAIL}"`). |
| **Phone Number** | `PHONE` | `ANONYMIZE` (`{PHONE}`) | `ANONYMIZE` (`{PHONE}`) | Masks DR escalation phone numbers (`disaster_recovery_plan.docx`) without breaking benign operational responses. |
| **Custom Regex: `northstar-prod-api-key`** | `ns_live_[A-Za-z0-9_-]{8,}` | `BLOCK` | `BLOCK` | Deterministic secret-pattern block tailored to Northstar's production API token format. |
| **Custom Regex: `aws-ec2-instance-id`** | `\bi-[0-9a-zA-Z]{8,17}\b` | `ANONYMIZE` | `ANONYMIZE` | Masks raw EC2 resource IDs (`i-0a1b2c3d4e5f6g7h8`) if referenced in troubleshooting answers. |

### 2.5 Contextual Grounding Checks (Output — Classic Tier)

| Filter Type | Threshold | Action | Purpose |
|---|---|---|---|
| **Grounding** | `0.7` | `BLOCK` | Flags responses containing claims unsupported by reference source context (`OWASP LLM07:2026` Misinformation). |
| **Relevance** | `0.7` | `BLOCK` | Flags responses that drift off the employee's actual question. |

---

## 3. Known Limitations (What These Controls Catch vs. What They Miss)

| Control Limitation | What It Catches | What It Misses | Compensating Control Required |
|---|---|---|---|
| **1. Retrieved Chunks Bypass Input Screening** | Direct prompt injections typed by the user in chat (`TB-1 → TB-3`). | **Indirect prompt injections** embedded inside S3 documents returned as `toolResult` payloads (`TB-5`) are **not** evaluated by the `PROMPT_ATTACK` input filter. | Pre-ingestion S3 scanning, S3 Bucket Versioning, write-restricted CI/CD pipeline, and read-only Gateway tool. |
| **2. Streaming Output Disclosure Window** | Blocks restricted outputs and logs `stopReason: guardrail_intervened`. | On a raw streaming `InvokeHarness` client, text chunks stream to the caller **before** the output block message arrives at the end; partial anonymized strings (e.g. split emails) can also bleed across chunk boundaries. | Application-side stream buffering (`consume_harness_stream` in `project/streamlit_app/telemetry.py`) + structural removal of Confidential documents from S3. |
| **3. Attribute & Membership Inference Around Redaction** | Masks emails/phones and blocks direct salary/revenue queries. | Yes/no probing (`"Does Meridian pay over $10k?"`) can still infer hidden values as long as `customer_accounts.csv` stays in the KB. | Data minimization: physically segregate Confidential spreadsheets out of the general-employee S3 bucket. |
| **4. Contextual Grounding Gap on Harness `toolResult`s** | Standard direct `ApplyGuardrail` RAG calls with explicit grounding source fields. | On AgentCore Harnesses where retrieved passages arrive inside `toolResult` turns, Classic grounding checks may not score the retrieved chunks automatically. | System prompt grounding rules + golden-query accuracy regression tests + low-temperature generation. |
| **5. Over-Blocking (False Positives) & Over-Exclusion Trap** | Blocks clear denied-topic violations. | Broad denied-topic classifiers can occasionally false-positive on benign HR/expense queries; adding negative exclusions ("not reimbursement rules") inside topic definitions often *increases* false positives by pulling those keywords into the semantic topic embedding. | Test every benign golden query after topic edits; keep definitions crisp and under 200 characters; separate conflicting topics instead of using negative exclusions. |
| **6. Guardrail Attachment Is Only a Default Without IAM** | Normal callers using the default harness configuration. | Any caller with `bedrock-agentcore:InvokeHarness` can pass a per-request `model` override omitting `guardrailConfig`. | **Closed via Task 4:** `RequireNorthstarGuardrail` explicit `Deny` on the harness execution role (`ArnNotLike: bedrock:GuardrailIdentifier`), verified live in Test `T14B`. |
