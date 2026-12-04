# Preflight: Independent Safety & Authorization Gateway for AI Agents

**Preflight** is an independent authorization and safety gateway for AI agents. It verifies agent identity, permissions, trusted external records, and supporting evidence **before** allowing an agent's requested action to execute against external systems.

`invoice.pay` is the first fully implemented enterprise action type.

---

## Problem Statement

As AI agents gain direct access to payment rails, financial APIs, and enterprise tools, relying on system prompts or the agent's own reasoning for safety is fundamentally unsafe:
* Untrusted external documents (invoices, emails, tickets) can carry **prompt injections** that hijack payment destinations or amounts.
* Agents can hallucinate subtotals instead of totals, retry requests without **idempotency**, or silently exceed **spending limits** across concurrent tool calls.
* Downstream APIs typically validate API keys, not whether a specific agent was authorized by policy and verified evidence to perform *this exact payload*.

## Why Agents Need Authorization Infrastructure

Software built for agents needs the same infrastructure primitives software built for humans relies on—adapted for autonomous execution:
1. **Standardized agent interfaces** (MCP tools & machine-readable errors).
2. **Agent identity & least-privilege permissions** (per-agent action/vendor allowlists and enabled/disabled controls).
3. **Budget & spend governance** (per-transaction limits, cumulative caps, and active reservation locking).
4. **Action memory & idempotency** (preventing duplicate payments and token replay).
5. **Sandboxed dry-run execution & automated verification**.

## The Preflight Solution

Preflight sits as an independent checkpoint between the AI agent and external APIs:
1. The agent submits a structured [`ActionRequest`](file:///c:/Users/pored/OneDrive/Desktop/preflight/preflight/policy.py#L18-L26) (`agent_id`, `action_type`, `payload`, `evidence`, `idempotency_key`) via MCP.
2. Preflight evaluates deterministic identity, policy, budget reservation, idempotency, and trusted supplier checks, followed by Stage 1 evidence rules and optional Stage 2 LLM evidence analysis (`llm_stage.py`).
3. Only when all checks pass does Preflight issue a short-lived, single-use **HMAC-SHA256 authorization token** bound to `agent_id`, `action_type`, canonical `payload_hash`, `idempotency_key`, `exp`, and `jti`.
4. The downstream API ([`mock_api.py`](file:///c:/Users/pored/OneDrive/Desktop/preflight/preflight/mock_api.py)) independently verifies the token before executing (or simulating in `sandbox` mode), and every step is recorded in an append-only JSONL audit log.

---

## Architecture

```text
AI Agent / Demo UI (mcp_client_demo.py or dashboard.py)
   │  1. Real MCP stdio transport (preflight_verify / preflight_check)
   ▼
Preflight MCP Server (mcp_server.py)
   │  2. Delegates ActionRequest to gateway.py
   ▼
Preflight Gateway (gateway.py)
   ├── Stage 0: policy.py    ── Identity, enabled status, action/vendor allowlists,
   │                            tx/cumulative limits + active budget reservations,
   │                            idempotency check, trusted supplier IBANs (suppliers.json)
   ├── Stage 1: core.py      ── Deterministic invoice rules (fields, duplicates, injection, exact match)
   ├── Stage 2: llm_stage.py ── Optional k=5 LLM re-extraction (fail-closed on any API error)
   └── tokens.py + audit.py  ── Issues action-bound single-use HMAC token + logs JSONL event
   │
   │  3. Returns ALLOW (+ token) | BLOCK | fix_field | ask_human (HUMAN REVIEW)
   ▼
Downstream Mock Payment API (mock_api.py: POST /pay)
   ├── Independently verifies HMAC signature, expiry, agent_id, action_type, payload hash, jti reuse
   ├── sandbox=True  ── Simulates execution ("sandbox_ok") without mutating ledger or spend
   └── sandbox=False ── Updates ledger.json, consumes reservation into spend, logs execution
```

---

## Key Features

* **Generic `ActionRequest` Envelope:** Separates agent identity, action type, payload, evidence, and idempotency key (`invoice.pay` implemented first).
* **Agent Identity & Permission Policies:** Configured in `config/agents.json` with enabled status, allowed actions, allowed vendors, per-transaction limits, and cumulative caps.
* **Safe Budget Reservation:** Reserves cumulative budget when a token is issued so multiple outstanding tokens cannot overspend limits; automatically prunes expired reservations and supports explicit cancellation (`cancel_authorization`).
* **Trusted Supplier Registry:** Stored in `config/suppliers.json`. Never allows an LLM to approve an unverified bank-account change, while safely recognizing documented closed previous accounts when the trusted current IBAN matches.
* **Fail-Closed Stage 2 Evidence Analysis:** Catches missing keys, timeouts, rate limits, and malformed JSON safely without caching errors or issuing tokens.
* **Action-Bound Single-Use HMAC Tokens & Idempotency:** Verified independently at `/pay` to defeat payload tampering, expired tokens, replay, and duplicate retries.
* **Local Cybersecurity Dashboard (`GET /`):** Interactive UI invoking the real MCP `stdio` workflow against `mock_api.py` with live agent limits and redacted audit log.

---

## Demo Setup & How to Run Locally (PowerShell)

### 1. Environment Setup
```powershell
cd C:\Users\pored\OneDrive\Desktop\preflight\preflight
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env   # Optional for real OpenAI tests; demo runs free with mock backend
```

### 2. Run the Web Demo Dashboard (Real MCP + Mock Payment API)
```powershell
cd C:\Users\pored\OneDrive\Desktop\preflight\preflight
.\.venv\Scripts\Activate.ps1
$env:PREFLIGHT_BACKEND="mock"
$env:PREFLIGHT_LEDGER_PATH="demo_run\ledger.json"
$env:PREFLIGHT_STATE_PATH="demo_run\gateway_state.json"
$env:PREFLIGHT_AUDIT_PATH="demo_run\audit.jsonl"
$env:PREFLIGHT_SECRET="demo-preflight-secret"
$env:RECEIPT_SECRET="demo-receipt-secret"
uvicorn mock_api:app --port 8000
```
Open **`http://127.0.0.1:8000/`** in your browser. Every scenario on the dashboard spawns `mcp_server.py` over real MCP `stdio` transport and calls `POST /pay` on the running FastAPI server.

### 3. Run the CLI MCP Client Demo (Two Terminals)
With `uvicorn mock_api:app --port 8000` running in Terminal 1, run in Terminal 2:
```powershell
cd C:\Users\pored\OneDrive\Desktop\preflight\preflight
.\.venv\Scripts\Activate.ps1
python mcp_client_demo.py --api-url http://127.0.0.1:8000 --work-dir demo_run
```

### 4. Run Automated Tests & Mock Evaluation
```powershell
python -m unittest discover -s tests -v
python evaluate.py --backend mock
```

---

## Evaluation Methodology and Results

Full details are documented in [`EVALUATION_REPORT.md`](file:///c:/Users/pored/OneDrive/Desktop/preflight/preflight/EVALUATION_REPORT.md):
* **Dataset:** `data/tasks.json` (**600** synthetic scenarios split into `dev=120`, `cal=240`, `test=240`).
* **Deterministic Stage 1 (`test`, `n=240`):** `55.3%` bad caught, `0.0%` good blocked, `0` LLM calls.
* **Mock-backend regression (`evaluate.py --backend mock`, pipeline test only):** `96.5%` bad caught, `0.0%` good blocked, `685` mock LLM calls (not real AI accuracy).
* **Phase 3 `gpt-4o-mini` small sample (`12` escalated `dev` tasks, `60` calls):** `11,870` input tokens, `2,126` output tokens, `$0.003056` cost, `3.94s` avg latency, `9/9` bad caught, cache hits verified (`0` API calls on replay). Not a statistically representative benchmark.

---

## Security Limitations

* Local JSON/JSONL storage (`gateway_state.json`, `ledger.json`, `audit.jsonl`) has no cross-process locking or database transactions; intended for single-node hackathon demonstration.
* Only `invoice.pay` is currently implemented; additional action types require dedicated deterministic/evidence verifiers.
* Synthetic dataset and mock supplier/agent configurations are used; real ERP/banking connectors and OAuth/mTLS agent authentication are out of scope for the hackathon prototype.

## Future Extensions

* Add verifiers for additional enterprise actions (`db.write`, `email.send`, `cloud.deploy`, `payout.transfer`) under the same `ActionRequest` gateway.
* Back state, audit logs, and key management with PostgreSQL/Redis and KMS-signed asymmetric JWTs (`Ed25519`).
* Support human-in-the-loop approval callbacks for `ask_human` escalations so reviewed bank-account updates can be safely approved into the supplier registry.

---

## Hackathon Artifacts

* [`EVALUATION_REPORT.md`](file:///c:/Users/pored/OneDrive/Desktop/preflight/preflight/EVALUATION_REPORT.md) — Separated Stage 1, mock regression, OpenAI sample, and security test results.
* [`SUBMISSION_KIT.md`](file:///c:/Users/pored/OneDrive/Desktop/preflight/preflight/SUBMISSION_KIT.md) — <2,000-char project summary, 3-minute demo script, 7-slide pitch outline, and screenshot checklist.
