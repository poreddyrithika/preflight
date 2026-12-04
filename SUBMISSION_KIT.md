# Preflight — Hackathon Submission Kit

## 1. Concise Project Summary (Under 2,000 Characters)

Preflight is an independent safety and authorization gateway for AI agents that verifies agent identity, permissions, trusted external records, and supporting evidence before any action reaches an external system.

Modern AI agents increasingly call APIs that move money, modify records, or trigger external side effects, yet most tool integrations rely on prompt instructions alone. Prompt injections hidden inside untrusted documents, hallucinated parameters, duplicate retries, and compromised credentials can cause costly unauthorized actions.

Preflight solves this by inserting a deterministic, fail-closed checkpoint between the agent and external APIs via the Model Context Protocol (MCP):

1. **Identity & Policy Engine:** Authenticates `agent_id`, checks enabled status, permitted `action_type`s, vendor allowlists, per-transaction caps, and cumulative spend limits with reservation tracking so concurrent tokens cannot overspend budgets.
2. **Trusted Supplier & Evidence Verification:** Compares proposed bank accounts against trusted supplier records (never letting an LLM approve unverified bank-account changes) and runs deterministic Stage 1 checks plus optional Stage 2 LLM re-extraction with split-conformal risk calibration. Any API failure or ambiguous change fails closed to human review.
3. **Action-Bound Single-Use Tokens & Audit Trail:** Approved actions receive a short-lived HMAC-SHA256 token bound to `agent_id`, `action_type`, canonical payload hash, `idempotency_key`, and single-use `jti`. The downstream payment API independently verifies the token before executing (with sandbox dry-run support) and records every decision in an append-only JSONL audit log without leaking secrets.

`invoice.pay` is Preflight's first fully implemented action type, demonstrated end-to-end with an MCP client, MCP server, FastAPI mock payment API, and local cybersecurity dashboard.

---

## 2. Suggested 3-Minute Demo Script

* **0:00 – 0:35 | Problem & Positioning:**
  "AI agents can already call payment and enterprise APIs, but prompt instructions don't stop prompt injection, hallucinated amounts, duplicate retries, or runaway spending. **Preflight** is an independent authorization and safety gateway that agents call via MCP *before* touching external systems. Today we'll show our first implemented action: `invoice.pay`."
* **0:35 – 1:10 | Architecture & Policy Overview (Dashboard Top + Agents Panel):**
  Point to the architecture flow and the **Configured Agents** table on `http://127.0.0.1:8000/`. Highlight `finance-agent-1` (enabled, `$5,000/tx`, `$10,000` cumulative budget) vs `disabled-agent` and `readonly-agent`, and explain that the **Sandbox** badge means zero real money moves.
* **1:10 – 1:45 | Scenario 1: Safe Payment via Real MCP (`ALLOW -> EXECUTED`):**
  Select **1. Safe invoice payment** and click **Run Selected Scenario via MCP**. Point out that the dashboard spawned `mcp_server.py` over real `stdio` MCP transport, discovered `preflight_check` and `preflight_verify`, passed policy + supplier + evidence checks, issued a short-lived HMAC token, and the Payment API independently verified the token before returning `sandbox_ok`.
* **1:45 – 2:30 | Scenarios 3 & 6: Prompt Injection / Untrusted Bank & Tampered Token:**
  * Run **3. Untrusted bank account**: show how a fake `"bank details changed"` notice in the invoice triggers **HUMAN REVIEW**—Preflight refuses to let an LLM approve an unverified IBAN.
  * Run **6. Tampered authorization token**: show that even after MCP issues a valid token for `$500`, mutating the amount to `$900` before calling `/pay` causes the Payment API to reject with **`403 TOKEN_MISMATCH`**.
* **2:30 – 3:00 | Audit Log, Budget Reservation & Wrap-up:**
  Scroll to the **Structured Audit Log** showing every `allow`, `ask_human`, `rejected`, and `sandbox_executed` event with redacted `token_id`s and zero leaked secrets. Summarize: `21+` automated tests passing, deterministic Stage 1 + fail-closed Stage 2 design, ready to extend to additional enterprise actions beyond `invoice.pay`.

---

## 3. Pitch Deck Outline (7 Slides)

1. **Title & Positioning:** *Preflight — Independent Safety & Authorization Gateway for AI Agents* (Homingo Hack Days A1).
2. **The Problem:** Why prompt-only guardrails fail when agents hold real tools (prompt injection in invoices, wrong amounts, duplicate retries, overspending, unverified bank changes).
3. **The Solution:** A zero-trust pre-execution checkpoint (`Agent -> MCP Preflight -> Signed Token -> External API`) with fail-closed defaults.
4. **Architecture & Security Controls:** `ActionRequest` envelope, Agent Identity & Policy Engine, Budget Reservations, Trusted Supplier Registry, Stage 1 Rules + Stage 2 LLM Analysis, Single-Use HMAC Tokens, Append-Only Audit Log.
5. **Live Demo (`invoice.pay`):** Screenshots/walkthrough of MCP stdio integration, Safe Payment (`ALLOW`), Untrusted IBAN (`HUMAN REVIEW`), and Tampered Token (`403 TOKEN_MISMATCH`).
6. **Evaluation & Verification:** Clear separation of 600-task synthetic dataset (`dev`/`cal`/`test`), Stage 1 deterministic precision (0 false allows), mock pipeline regression, 12-task `gpt-4o-mini` sample (`$0.003` / 60 calls / cache verified), and automated security test suite.
7. **Roadmap & Extensions:** Expanding `ActionRequest` verifiers beyond `invoice.pay` (`db.write`, `email.send`, `cloud.deploy`), centralized policy/key management (KMS/JWT), and multi-agent budget governance.

---

## 4. Screenshots to Capture

1. **Dashboard Overview & Architecture Banner:** Showing `Total Agents Configured`, `Supported Action Types (invoice.pay)`, `SANDBOX (DRY-RUN)` badge, and the 5-step architecture flow.
2. **Scenario 1 (`ALLOW -> EXECUTED`):** All 7 verification steps green (`ALLOW` -> `EXECUTED`) plus MCP `stdio` metadata.
3. **Scenario 3 (`HUMAN REVIEW`):** Untrusted bank account / bank-change injection halted at Supplier Verification with amber `HUMAN REVIEW` indicator and no token issued.
4. **Scenario 6 (`403 TOKEN_MISMATCH`):** Gateway `ALLOW` followed by red `REJECTED` at Token Verification / Payment Execution after payload tampering.
5. **Configured Agents & Audit Log:** Agent spending limits (`spent + reserved / limit`) and live JSONL audit rows showing redacted `token_id`s and zero secrets.
6. **Terminal Output:** Passing `unittest` security suite + `evaluate.py --backend mock` baseline.
