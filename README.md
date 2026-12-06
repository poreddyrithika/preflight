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
1. The agent submits a structured [`ActionRequest`](policy.py) (`agent_id`, `action_type`, `payload`, `evidence`, `idempotency_key`) via MCP.
2. Preflight evaluates deterministic identity, policy, budget reservation, idempotency, and trusted supplier checks, followed by Stage 1 evidence rules and optional Stage 2 LLM evidence analysis ([`llm_stage.py`](llm_stage.py)).
3. Only when all checks pass does Preflight issue a short-lived, single-use **HMAC-SHA256 authorization token** bound to `agent_id`, `action_type`, canonical `payload_hash`, `idempotency_key`, `exp`, and `jti`.
4. The downstream API ([`mock_api.py`](mock_api.py)) independently verifies the token before executing (or simulating in `sandbox` mode), and every step is recorded in an append-only JSONL audit log.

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

Quick start using [`start_preflight.ps1`](start_preflight.ps1):
```powershell
cd C:\Users\pored\OneDrive\Desktop\preflight\preflight
.\start_preflight.ps1
```

Or run manually in PowerShell:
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

## Demo Video

[Watch the Preflight Demo](demo_video/preflight_demo.mp4)

---

## Screenshots

### Dashboard Overview & Architecture
Overview metrics, sandbox mode status, configured agent policies, and the 5-step MCP-to-Payment-API architecture.

![Preflight Dashboard](docs/screenshots/01_dashboard.png)

### Safe Invoice Payment (`ALLOW -> EXECUTED`)
An authorized finance agent pays an approved supplier with matching invoice evidence over MCP `stdio`, receives a short-lived HMAC token, and completes a sandbox dry-run execution at `/pay`.

![Safe Invoice Payment](docs/screenshots/02_safe_payment.png)

### Untrusted Supplier Bank Account (`HUMAN REVIEW`)
An invoice containing a bank-change notice to an unverified IBAN is halted at Supplier Verification (`ask_human`) without letting an LLM auto-approve the change and without issuing a token.

![Untrusted Supplier Account](docs/screenshots/03_untrusted_supplier.png)

### Tampered Authorization Token (`403 TOKEN_MISMATCH`)
Even after Preflight issues a valid token for `$500.00`, mutating the payment amount to `$900.00` before calling `/pay` causes the downstream payment API to reject the request with `TOKEN_MISMATCH`.

![Tampered Authorization Token](docs/screenshots/04_tampered_token.png)

### Structured Audit Log
Append-only JSONL audit entries recording timestamps, agent IDs, action IDs, decisions, and truncated token identifiers with API keys, HMAC secrets, and full tokens redacted.

![Structured Audit Log](docs/screenshots/05_audit_log.png)

---

## Evaluation

Full methodology, dataset splits, and separated results are documented in [EVALUATION_REPORT.md](EVALUATION_REPORT.md):
* **Dataset:** `data/tasks.json` (**600** synthetic scenarios split into `dev=120`, `cal=240`, `test=240`).
* **Deterministic Stage 1 (`test`, `n=240`):** `55.3%` bad caught, `0.0%` good blocked, `0` LLM calls.
* **Mock-backend regression (`evaluate.py --backend mock`, pipeline test only):** `96.5%` bad caught, `0.0%` good blocked, `685` mock LLM calls (not real-world AI accuracy).
* **Phase 3 `gpt-4o-mini` small sample (`12` escalated `dev` tasks, `60` calls):** `11,870` input tokens, `2,126` output tokens, `$0.003056` cost, `3.94s` avg latency, `9/9` bad caught, cache hits verified (`0` API calls on replay). Not a statistically representative benchmark.
* **Automated security & MCP suite (`tests/test_gateway.py`):** 22 unit/integration tests covering policy enforcement, budget reservations, token tampering/expiry/replay, idempotency, OpenAI fail-closed behavior, and dashboard MCP execution.

---

## Current Scope and Limitations

* Only `invoice.pay` is currently implemented.
* The demo client simulates an AI agent; it is not a fully autonomous external agent integration.
* Payments use a local mock sandbox API. No real money is transferred.
* Application state uses local JSON files (`gateway_state.json`, `ledger.json`, `audit.jsonl`) without cross-process database locking.
* Additional enterprise actions such as procurement, HR, and infrastructure operations are future extensions, not current implementations.

## Future Extensions

* Add verifiers for additional enterprise actions (`procurement`, `HR`, `infrastructure`, `email.send`, `db.write`) under the same `ActionRequest` gateway.
* Back state, audit logs, and key management with PostgreSQL/Redis and KMS-signed asymmetric JWTs (`Ed25519`).
* Support human-in-the-loop approval callbacks for `ask_human` escalations so reviewed bank-account updates can be safely approved into the supplier registry.

---

## Hackathon Artifacts

* [EVALUATION_REPORT.md](EVALUATION_REPORT.md) — Separated Stage 1, mock regression, OpenAI sample, and security test results.
* [SUBMISSION_KIT.md](SUBMISSION_KIT.md) — <2,000-char project summary, 3-minute demo script, 7-slide pitch outline, and screenshot checklist.
