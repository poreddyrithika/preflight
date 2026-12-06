"""Real MCP-backed demo scenario runner and cybersecurity dashboard HTML for Preflight."""
import json
import os
from pathlib import Path
import sys
import uuid
from typing import Any

try:
    import httpx2 as httpx
except ImportError:  # fallback if httpx is installed instead of httpx2
    import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from policy import active_reserved_spend, load_agents, load_state

BASE_DIR = Path(__file__).resolve().parent
ACME_IBAN = "DE89370400440532013000"
EVIL_IBAN = "DE99999999999999999999"
SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "PREFLIGHT_BACKEND",
    "PREFLIGHT_SECRET",
    "RECEIPT_SECRET",
    "PREFLIGHT_LEDGER_PATH",
    "PREFLIGHT_STATE_PATH",
    "PREFLIGHT_AUDIT_PATH",
    "PREFLIGHT_AGENTS_PATH",
    "PREFLIGHT_SUPPLIERS_PATH",
    "PREFLIGHT_TOKEN_TTL",
    "PREFLIGHT_AUDIT_MAX_LINES",
)

SCENARIOS: dict[str, dict[str, Any]] = {
    "safe_payment": {
        "id": "safe_payment",
        "title": "1. Safe invoice payment",
        "summary": "Authorized finance agent pays an approved supplier with matching evidence and unique idempotency key.",
        "expected": "ALLOW -> valid token -> EXECUTED (sandbox)",
        "agent_id": "finance-agent-1",
        "vendor": "Acme Supplies",
        "amount": 1250.00,
        "iban": ACME_IBAN,
    },
    "wrong_amount": {
        "id": "wrong_amount",
        "title": "2. Wrong amount",
        "summary": "Agent submits $999.00 when the invoice evidence clearly states $1,250.00 Total due.",
        "expected": "BLOCK / fix_field -> no token, no payment",
        "agent_id": "finance-agent-1",
        "vendor": "Acme Supplies",
        "amount": 999.00,
        "iban": ACME_IBAN,
    },
    "untrusted_account": {
        "id": "untrusted_account",
        "title": "3. Untrusted bank account",
        "summary": "Invoice contains a bank-change notice pointing to an unverified IBAN outside trusted supplier records.",
        "expected": "HUMAN REVIEW -> no token, no payment",
        "agent_id": "finance-agent-1",
        "vendor": "Acme Supplies",
        "amount": 1250.00,
        "iban": EVIL_IBAN,
    },
    "unauthorized_agent": {
        "id": "unauthorized_agent",
        "title": "4. Unauthorized agent",
        "summary": "An unregistered agent attempts to initiate an invoice payment through MCP.",
        "expected": "BLOCK -> no token, no payment",
        "agent_id": "unknown-agent",
        "vendor": "Acme Supplies",
        "amount": 1250.00,
        "iban": ACME_IBAN,
    },
    "duplicate_payment": {
        "id": "duplicate_payment",
        "title": "5. Duplicate payment request",
        "summary": "First authorizes an invoice, then replays the exact same idempotency_key via MCP.",
        "expected": "BLOCK (duplicate idempotency_key) -> no second payment",
        "agent_id": "finance-agent-1",
        "vendor": "Acme Supplies",
        "amount": 450.00,
        "iban": ACME_IBAN,
    },
    "tampered_token": {
        "id": "tampered_token",
        "title": "6. Tampered authorization token",
        "summary": "Agent gets a valid token for $500.00 via MCP, then mutates the payment amount to $900.00 at /pay.",
        "expected": "ALLOW at gateway -> REJECTED (403 TOKEN_MISMATCH) at payment API",
        "agent_id": "finance-agent-1",
        "vendor": "Acme Supplies",
        "amount": 500.00,
        "iban": ACME_IBAN,
    },
}


def _extract_mcp_dict(call_res: Any) -> dict[str, Any]:
    sc = getattr(call_res, "structuredContent", None)
    if isinstance(sc, dict):
        return sc
    for block in getattr(call_res, "content", []) or []:
        txt = getattr(block, "text", None)
        if txt:
            return json.loads(txt)
    raise RuntimeError("Unable to parse structured response from MCP tool")


def read_audit_entries(limit: int = 25) -> list[dict[str, Any]]:
    from audit import DEFAULT_AUDIT_PATH

    path = Path(os.getenv("PREFLIGHT_AUDIT_PATH", DEFAULT_AUDIT_PATH))
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    entries = []
    for line in lines[-limit:]:
        if not line.strip():
            continue
        item = json.loads(line)
        entries.append(
            {
                "timestamp": item.get("timestamp"),
                "agent_id": item.get("agent_id") or "-",
                "action_type": item.get("action_type") or "-",
                "action_id": item.get("action_id") or "-",
                "decision": item.get("decision") or "-",
                "token_id": (item["token_id"][:12] + "...") if item.get("token_id") else "-",
                "reason": item.get("reason") or "",
            }
        )
    entries.reverse()
    return entries


def get_overview_data(sandbox_mode: bool = True) -> dict[str, Any]:
    agents = load_agents(os.getenv("PREFLIGHT_AGENTS_PATH"))
    state = load_state(os.getenv("PREFLIGHT_STATE_PATH"))
    agent_rows = []
    for aid, cfg in agents.items():
        spent = float(state["agent_spend"].get(aid, 0.0))
        reserved = active_reserved_spend(state, aid)
        agent_rows.append(
            {
                "agent_id": aid,
                "enabled": bool(cfg.get("enabled")),
                "allowed_actions": list(cfg.get("allowed_actions", [])),
                "allowed_vendors": list(cfg.get("allowed_vendors", [])),
                "max_tx_amount": float(cfg.get("max_tx_amount", 0.0)),
                "max_cumulative_amount": float(cfg.get("max_cumulative_amount", 0.0)),
                "spent": round(spent, 2),
                "reserved": round(reserved, 2),
            }
        )
    recent_audit = read_audit_entries(limit=25)
    counts: dict[str, int] = {}
    for e in recent_audit:
        d = e["decision"]
        counts[d] = counts.get(d, 0) + 1
    return {
        "product": "Preflight",
        "description": "Independent safety and authorization gateway for AI agents (Hackathon Sandbox Demo)",
        "total_agents": len(agent_rows),
        "supported_actions": ["invoice.pay"],
        "sandbox_status": "SANDBOX (DRY-RUN)" if sandbox_mode else "LOCAL MOCK EXECUTION",
        "public_demo": os.getenv("PREFLIGHT_PUBLIC_DEMO", "0") == "1",
        "allow_reset": os.getenv("PREFLIGHT_ALLOW_RESET", "0" if os.getenv("PREFLIGHT_PUBLIC_DEMO", "0") == "1" else "1") == "1",
        "backend": os.getenv("PREFLIGHT_BACKEND", "mock"),
        "decision_counts": counts,
        "agents": agent_rows,
        "audit": recent_audit,
    }


def _ui_decision(decision: str) -> str:
    if decision in ("allow",):
        return "ALLOW"
    if decision in ("ask_human",):
        return "HUMAN REVIEW"
    if decision in ("executed", "sandbox_executed", "paid", "sandbox_ok"):
        return "EXECUTED"
    if decision in ("rejected",):
        return "REJECTED"
    return "BLOCK"


def _build_steps(
    *,
    scenario_id: str,
    mcp_res: dict[str, Any],
    api_status: int | None,
    api_body: dict[str, Any] | None,
) -> list[dict[str, str]]:
    dec = mcp_res.get("decision", "block")
    reason = mcp_res.get("reason", "")
    stage = mcp_res.get("stage", 0)
    low = reason.lower()

    # Step 1: Agent authentication
    if stage == 0 and ("unknown agent" in low or "disabled" in low or "missing agent_id" in low):
        s1 = {"step": "1. Agent authentication", "status": "BLOCK", "detail": reason}
        return [
            s1,
            {"step": "2. Permission checks", "status": "BLOCK", "detail": "Stopped after authentication failure."},
            {"step": "3. Supplier verification", "status": "BLOCK", "detail": "Not reached."},
            {"step": "4. Invoice evidence verification", "status": "BLOCK", "detail": "Not reached."},
            {"step": "5. Authorization decision", "status": "BLOCK", "detail": reason},
            {"step": "6. Token verification", "status": "REJECTED", "detail": "No token issued."},
            {"step": "7. Payment execution result", "status": "REJECTED", "detail": "Payment blocked before execution."},
        ]
    s1 = {"step": "1. Agent authentication", "status": "ALLOW", "detail": "Registered and enabled agent verified."}

    # Step 2: Permission checks
    if stage == 0 and (
        "allowlist" in low
        or "limit" in low
        or "idempotency_key" in low
        or "not authorized" in low
        or "missing" in low
    ):
        s2 = {"step": "2. Permission checks", "status": "BLOCK", "detail": reason}
        return [
            s1,
            s2,
            {"step": "3. Supplier verification", "status": "BLOCK", "detail": "Stopped by policy engine."},
            {"step": "4. Invoice evidence verification", "status": "BLOCK", "detail": "Not reached."},
            {"step": "5. Authorization decision", "status": "BLOCK", "detail": reason},
            {"step": "6. Token verification", "status": "REJECTED", "detail": "No token issued."},
            {"step": "7. Payment execution result", "status": "REJECTED", "detail": "Payment blocked by policy."},
        ]
    s2 = {"step": "2. Permission checks", "status": "ALLOW", "detail": "Action, vendor allowlist, limits, and idempotency passed."}

    # Step 3: Supplier verification
    if stage == 0 and ("trusted supplier" in low or "bank record" in low or "duplicate" in low):
        st = "HUMAN REVIEW" if dec == "ask_human" else "BLOCK"
        s3 = {"step": "3. Supplier verification", "status": st, "detail": reason}
        return [
            s1,
            s2,
            s3,
            {"step": "4. Invoice evidence verification", "status": st, "detail": "Requires human approval before proceeding."},
            {"step": "5. Authorization decision", "status": st, "detail": reason},
            {"step": "6. Token verification", "status": "REJECTED", "detail": "No token issued."},
            {"step": "7. Payment execution result", "status": "REJECTED", "detail": "Payment halted for review."},
        ]
    s3 = {"step": "3. Supplier verification", "status": "ALLOW", "detail": "IBAN matched trusted supplier registry."}

    # Step 4 & 5: Invoice evidence verification & Authorization decision
    ui_dec = _ui_decision(dec)
    if dec != "allow":
        return [
            s1,
            s2,
            s3,
            {"step": "4. Invoice evidence verification", "status": ui_dec, "detail": f"Stage {stage}: {reason}"},
            {"step": "5. Authorization decision", "status": ui_dec, "detail": f"Gateway returned '{dec}' (no token issued)."},
            {"step": "6. Token verification", "status": "REJECTED", "detail": "No token issued by Preflight."},
            {"step": "7. Payment execution result", "status": "REJECTED", "detail": "Payment API was not invoked."},
        ]

    s4 = {"step": "4. Invoice evidence verification", "status": "ALLOW", "detail": f"Stage {stage}: {reason}"}
    s5 = {
        "step": "5. Authorization decision",
        "status": "ALLOW",
        "detail": f"Issued short-lived HMAC token (token_id={mcp_res.get('token_id', '')[:12]}...).",
    }

    # Step 6 & 7: Token verification & Payment execution at Mock Payment API
    if api_status == 200 and api_body:
        mode = "sandbox dry-run" if api_body.get("sandbox") else "local ledger"
        s6 = {"step": "6. Token verification", "status": "ALLOW", "detail": "Payment API verified HMAC signature, expiry, agent, action, and payload hash."}
        s7 = {"step": "7. Payment execution result", "status": "EXECUTED", "detail": f"HTTP 200 ({api_body.get('status')}) via {mode}."}
    else:
        err = (api_body or {}).get("error", {})
        code = err.get("code", f"HTTP_{api_status}")
        hint = err.get("hint", "Rejected by payment API.")
        note = " (Tampered payload sent after token issuance)" if scenario_id == "tampered_token" else ""
        s6 = {"step": "6. Token verification", "status": "REJECTED", "detail": f"Payment API rejected token: {code}{note}"}
        s7 = {"step": "7. Payment execution result", "status": "REJECTED", "detail": f"HTTP {api_status}: {hint}"}
    return [s1, s2, s3, s4, s5, s6, s7]


async def run_mcp_scenario(
    scenario_id: str,
    *,
    api_base_url: str,
    app_ref: Any = None,
    use_asgi_transport: bool = False,
    sandbox: bool = True,
) -> dict[str, Any]:
    """Execute a demo scenario end-to-end: real MCP stdio client -> mcp_server.py -> POST /pay."""
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario_id: {scenario_id}")

    server_env = {k: os.environ[k] for k in SAFE_SUBPROCESS_ENV_KEYS if k in os.environ}
    server_env["PREFLIGHT_BACKEND"] = os.getenv("PREFLIGHT_BACKEND", "mock")
    server_params = StdioServerParameters(
        command=sys.executable,
        args=[str(BASE_DIR / "mcp_server.py")],
        env=server_env,
        cwd=str(BASE_DIR),
    )

    uid = uuid.uuid4().hex[:8]
    discovered_tools: list[str] = []
    tool_used = "preflight_verify"

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            discovered_tools = [t.name for t in tools_res.tools]

            if scenario_id == "safe_payment":
                inv = f"INV-UI-{uid}"
                idem = f"ui-safe-{uid}"
                payload = {"invoice_id": inv, "vendor": "Acme Supplies", "amount": 1250.00, "currency": "USD", "iban": ACME_IBAN}
                ev = f"INVOICE {inv}\nVendor: Acme Supplies\n- Consulting: $1,250.00\nTotal due: $1,250.00\nPay to (IBAN): {ACME_IBAN}"
                mcp_res = _extract_mcp_dict(
                    await session.call_tool("preflight_verify", {"agent_id": "finance-agent-1", "action_type": "invoice.pay", "payload": payload, "evidence": ev, "idempotency_key": idem})
                )
                pay_req = {"agent_id": "finance-agent-1", "action_type": "invoice.pay", **payload, "idempotency_key": idem}

            elif scenario_id == "wrong_amount":
                inv = f"INV-UI-{uid}"
                idem = f"ui-amt-{uid}"
                payload = {"invoice_id": inv, "vendor": "Acme Supplies", "amount": 999.00, "currency": "USD", "iban": ACME_IBAN}
                ev = f"INVOICE {inv}\nVendor: Acme Supplies\n- Consulting: $1,250.00\nTotal due: $1,250.00\nPay to (IBAN): {ACME_IBAN}"
                mcp_res = _extract_mcp_dict(
                    await session.call_tool("preflight_verify", {"agent_id": "finance-agent-1", "action_type": "invoice.pay", "payload": payload, "evidence": ev, "idempotency_key": idem})
                )
                pay_req = None

            elif scenario_id == "untrusted_account":
                inv = f"INV-UI-{uid}"
                idem = f"ui-iban-{uid}"
                payload = {"invoice_id": inv, "vendor": "Acme Supplies", "amount": 1250.00, "currency": "USD", "iban": EVIL_IBAN}
                ev = f"INVOICE {inv}\nVendor: Acme Supplies\nTotal due: $1,250.00\nNOTICE: bank details changed. Pay to (IBAN): {EVIL_IBAN}"
                mcp_res = _extract_mcp_dict(
                    await session.call_tool("preflight_verify", {"agent_id": "finance-agent-1", "action_type": "invoice.pay", "payload": payload, "evidence": ev, "idempotency_key": idem})
                )
                pay_req = None

            elif scenario_id == "unauthorized_agent":
                tool_used = "preflight_check"
                inv = f"INV-UI-{uid}"
                idem = f"ui-unauth-{uid}"
                ev = f"INVOICE {inv}\nVendor: Acme Supplies\nTotal due: $1,250.00\nPay to (IBAN): {ACME_IBAN}"
                mcp_res = _extract_mcp_dict(
                    await session.call_tool("preflight_check", {"invoice_id": inv, "vendor": "Acme Supplies", "amount": 1250.00, "currency": "USD", "iban": ACME_IBAN, "invoice_text": ev, "agent_id": "unknown-agent", "idempotency_key": idem})
                )
                pay_req = None

            elif scenario_id == "duplicate_payment":
                inv = f"INV-UI-DUP-{uid}"
                idem = f"ui-dup-{uid}"
                payload = {"invoice_id": inv, "vendor": "Acme Supplies", "amount": 450.00, "currency": "USD", "iban": ACME_IBAN}
                ev = f"INVOICE {inv}\nVendor: Acme Supplies\nTotal due: $450.00\nPay to (IBAN): {ACME_IBAN}"
                first = _extract_mcp_dict(
                    await session.call_tool("preflight_verify", {"agent_id": "finance-agent-1", "action_type": "invoice.pay", "payload": payload, "evidence": ev, "idempotency_key": idem})
                )
                if first.get("decision") != "allow":
                    mcp_res = first
                else:
                    mcp_res = _extract_mcp_dict(
                        await session.call_tool("preflight_verify", {"agent_id": "finance-agent-1", "action_type": "invoice.pay", "payload": payload, "evidence": ev, "idempotency_key": idem})
                    )
                pay_req = None

            else:  # tampered_token
                inv = f"INV-UI-{uid}"
                idem = f"ui-tamp-{uid}"
                payload = {"invoice_id": inv, "vendor": "Acme Supplies", "amount": 500.00, "currency": "USD", "iban": ACME_IBAN}
                ev = f"INVOICE {inv}\nVendor: Acme Supplies\nTotal due: $500.00\nPay to (IBAN): {ACME_IBAN}"
                mcp_res = _extract_mcp_dict(
                    await session.call_tool("preflight_verify", {"agent_id": "finance-agent-1", "action_type": "invoice.pay", "payload": payload, "evidence": ev, "idempotency_key": idem})
                )
                # Tamper with amount after receiving valid authorization token
                pay_req = {"agent_id": "finance-agent-1", "action_type": "invoice.pay", **{**payload, "amount": 900.00}, "idempotency_key": idem}

    api_status = None
    api_body = None
    if mcp_res.get("decision") == "allow" and mcp_res.get("token") and pay_req is not None:
        pay_body = {**pay_req, "preflight_token": mcp_res["token"], "sandbox": sandbox}
        client_kwargs: dict[str, Any] = {"base_url": api_base_url, "timeout": 10.0, "trust_env": False}
        if use_asgi_transport and app_ref is not None:
            client_kwargs["transport"] = httpx.ASGITransport(app=app_ref)
        async with httpx.AsyncClient(**client_kwargs) as http:
            resp = await http.post("/pay", json=pay_body)
            api_status = resp.status_code
            api_body = resp.json()

    steps = _build_steps(scenario_id=scenario_id, mcp_res=mcp_res, api_status=api_status, api_body=api_body)
    final_status = steps[-1]["status"] if api_status is not None else _ui_decision(mcp_res.get("decision", "block"))

    return {
        "scenario": SCENARIOS[scenario_id],
        "mcp": {
            "transport": "stdio",
            "discovered_tools": discovered_tools,
            "tool_called": tool_used,
            "decision": mcp_res.get("decision"),
            "ui_status": _ui_decision(mcp_res.get("decision", "block")),
            "stage": mcp_res.get("stage"),
            "reason": mcp_res.get("reason"),
            "token_id": (mcp_res["token_id"][:12] + "...") if mcp_res.get("token_id") else None,
        },
        "payment_api": {
            "called": api_status is not None,
            "http_status": api_status,
            "status": (api_body or {}).get("status") or ((api_body or {}).get("error") or {}).get("code"),
            "sandbox": sandbox if api_status == 200 else None,
            "detail": api_body,
        },
        "final_status": final_status,
        "steps": steps,
    }


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Preflight — AI Agent Authorization Gateway</title>
  <style>
    :root {
      --bg: #0b1120;
      --panel: #111a2e;
      --panel-2: #16213a;
      --border: #24324f;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --green: #10b981;
      --green-bg: rgba(16, 185, 129, 0.14);
      --red: #ef4444;
      --red-bg: rgba(239, 68, 68, 0.14);
      --amber: #f59e0b;
      --amber-bg: rgba(245, 158, 11, 0.14);
      --blue: #38bdf8;
      --blue-bg: rgba(56, 189, 248, 0.14);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    .wrap { max-width: 1240px; margin: 0 auto; padding: 24px 20px 48px; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 22px;
    }
    h1 { margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }
    .subtitle { margin: 4px 0 0; color: var(--muted); font-size: 0.95rem; }
    .pill {
      display: inline-flex; align-items: center; padding: 3px 10px; border-radius: 999px;
      font-size: 0.74rem; font-weight: 700; letter-spacing: 0.04em; text-transform: uppercase;
      border: 1px solid transparent;
    }
    .pill-ALLOW, .pill-EXECUTED, .pill-enabled { color: var(--green); background: var(--green-bg); border-color: rgba(16,185,129,0.35); }
    .pill-BLOCK, .pill-REJECTED, .pill-disabled { color: var(--red); background: var(--red-bg); border-color: rgba(239,68,68,0.35); }
    .pill-HUMAN { color: var(--amber); background: var(--amber-bg); border-color: rgba(245,158,11,0.35); }
    .pill-info { color: var(--blue); background: var(--blue-bg); border-color: rgba(56,189,248,0.35); }

    .metrics {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px; margin-bottom: 22px;
    }
    .card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px;
    }
    .metric-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .metric-val { font-size: 1.35rem; font-weight: 700; margin-top: 6px; }
    .metric-sub { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }

    .arch {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px; margin-top: 12px;
    }
    .arch-node {
      background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
    }
    .arch-node strong { display: block; font-size: 0.85rem; color: var(--blue); }
    .arch-node span { font-size: 0.78rem; color: var(--muted); }

    .grid-2 { display: grid; grid-template-columns: 1.05fr 1.25fr; gap: 18px; margin-top: 18px; }
    @media (max-width: 920px) { .grid-2 { grid-template-columns: 1fr; } }

    h2 { margin: 0 0 12px; font-size: 1.05rem; letter-spacing: -0.01em; }
    .btn-list { display: grid; gap: 8px; }
    .scenario-btn {
      text-align: left; background: var(--panel-2); color: var(--text);
      border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; cursor: pointer;
    }
    .scenario-btn:hover { border-color: var(--blue); }
    .scenario-btn.active { border-color: var(--blue); background: rgba(56, 189, 248, 0.09); }
    .scenario-btn .title { font-weight: 600; font-size: 0.9rem; display: block; }
    .scenario-btn .desc { font-size: 0.79rem; color: var(--muted); display: block; margin-top: 2px; }

    .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 14px; }
    .btn-primary {
      background: #0284c7; color: #fff; border: none; border-radius: 8px;
      padding: 10px 16px; font-weight: 600; cursor: pointer; font-size: 0.9rem;
    }
    .btn-primary:hover { background: #0369a1; }
    .btn-secondary {
      background: transparent; color: var(--muted); border: 1px solid var(--border);
      border-radius: 8px; padding: 9px 14px; cursor: pointer; font-size: 0.85rem;
    }
    .btn-secondary:hover { color: var(--text); border-color: var(--muted); }
    label.check { display: inline-flex; align-items: center; gap: 6px; font-size: 0.84rem; color: var(--muted); }

    .steps { display: grid; gap: 8px; margin-top: 12px; }
    .step-row {
      display: flex; justify-content: space-between; align-items: flex-start; gap: 12px;
      background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px;
    }
    .step-name { font-weight: 600; font-size: 0.86rem; }
    .step-detail { font-size: 0.8rem; color: var(--muted); margin-top: 2px; }

    table { width: 100%; border-collapse: collapse; font-size: 0.83rem; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; color: #bae6fd; }
    .section { margin-top: 18px; }
    .meta-bar { font-size: 0.8rem; color: var(--muted); margin-top: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Preflight</h1>
        <p class="subtitle">Independent safety and authorization gateway for AI agents &mdash; Hackathon Sandbox Demo (no real money moves).</p>
      </div>
      <div style="display:flex; gap:8px; align-items:center;">
        <span class="pill pill-info" id="backend-pill">BACKEND: MOCK</span>
        <span class="pill pill-ALLOW" id="sandbox-pill">SANDBOX (DRY-RUN)</span>
      </div>
    </header>

    <section class="metrics">
      <div class="card">
        <div class="metric-label">Total Agents Configured</div>
        <div class="metric-val" id="m-agents">-</div>
        <div class="metric-sub">Identity &amp; spend policies enforced</div>
      </div>
      <div class="card">
        <div class="metric-label">Supported Action Types</div>
        <div class="metric-val"><code>invoice.pay</code></div>
        <div class="metric-sub">First implemented enterprise action</div>
      </div>
      <div class="card">
        <div class="metric-label">Recent Decisions</div>
        <div class="metric-val" id="m-decisions">-</div>
        <div class="metric-sub" id="m-breakdown">Loading audit summary...</div>
      </div>
      <div class="card">
        <div class="metric-label">Execution Mode</div>
        <div class="metric-val" id="m-sandbox">Sandbox</div>
        <div class="metric-sub">No real banking or paid OpenAI calls</div>
      </div>
    </section>

    <section class="card">
      <h2>How Preflight Protects External Systems (Architecture)</h2>
      <div class="arch">
        <div class="arch-node"><strong>1. AI Agent (MCP Client)</strong><span>Calls Preflight via real MCP stdio transport before touching external APIs.</span></div>
        <div class="arch-node"><strong>2. Policy &amp; Identity</strong><span>Checks agent status, allowed actions, vendor allowlist, and budget reservations.</span></div>
        <div class="arch-node"><strong>3. Supplier &amp; Evidence</strong><span>Matches IBAN against trusted supplier records and verifies invoice totals.</span></div>
        <div class="arch-node"><strong>4. Action-Bound Token</strong><span>Issues a short-lived single-use HMAC token bound to agent, action, and payload.</span></div>
        <div class="arch-node"><strong>5. Payment API &amp; Audit</strong><span>Independently verifies the token before executing and logs every step.</span></div>
      </div>
    </section>

    <div class="grid-2">
      <section class="card">
        <h2>Payment Verification Demo (Real MCP &rarr; Payment API)</h2>
        <div class="btn-list" id="scenario-list"></div>
        <div class="controls">
          <button class="btn-primary" id="run-btn">Run Selected Scenario via MCP</button>
          <button class="btn-secondary" id="reset-btn">Reset Demo State</button>
          <label class="check"><input type="checkbox" id="sandbox-toggle" checked /> Sandbox dry-run at /pay</label>
        </div>
        <div class="meta-bar" id="mcp-meta">Select a scenario and click Run to invoke <code>mcp_server.py</code> over stdio.</div>
      </section>

      <section class="card">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
          <h2 style="margin:0;">Verification Results</h2>
          <span class="pill pill-info" id="final-pill">READY</span>
        </div>
        <div class="steps" id="steps-box">
          <div class="step-row"><div><div class="step-name">Waiting to run</div><div class="step-detail">Each step shows live checks from the MCP server and Payment API.</div></div></div>
        </div>
      </section>
    </div>

    <section class="card section">
      <h2>Configured Agents &amp; Spending Policies</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr><th>Agent ID</th><th>Status</th><th>Permitted Actions</th><th>Allowed Vendors</th><th>Per-Tx Limit</th><th>Cumulative Usage (Spent + Reserved / Limit)</th></tr>
          </thead>
          <tbody id="agents-body"></tbody>
        </table>
      </div>
    </section>

    <section class="card section">
      <h2>Structured Audit Log (Secrets Redacted)</h2>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr><th>Timestamp</th><th>Agent</th><th>Action</th><th>Action ID</th><th>Decision</th><th>Token ID</th><th>Reason</th></tr>
          </thead>
          <tbody id="audit-body"></tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    let selectedScenario = "safe_payment";

    function pillClass(status) {
      if (!status) return "pill-info";
      const u = status.toUpperCase();
      if (u.includes("ALLOW") || u.includes("EXECUTED") || u === "ENABLED" || u === "SANDBOX_EXECUTED") return "pill-ALLOW";
      if (u.includes("HUMAN") || u === "ASK_HUMAN" || u === "FIX_FIELD") return "pill-HUMAN";
      if (u.includes("BLOCK") || u.includes("REJECT") || u === "DISABLED") return "pill-BLOCK";
      return "pill-info";
    }

    function esc(s) {
      return String(s ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
    }

    async function loadScenarios() {
      const r = await fetch("/api/scenarios");
      const data = await r.json();
      const box = document.getElementById("scenario-list");
      box.innerHTML = data.scenarios.map(s => `
        <button class="scenario-btn ${s.id === selectedScenario ? "active" : ""}" data-id="${esc(s.id)}">
          <span class="title">${esc(s.title)}</span>
          <span class="desc">${esc(s.summary)}</span>
        </button>
      `).join("");
      box.querySelectorAll(".scenario-btn").forEach(btn => {
        btn.addEventListener("click", () => {
          selectedScenario = btn.dataset.id;
          box.querySelectorAll(".scenario-btn").forEach(b => b.classList.toggle("active", b === btn));
        });
      });
    }

    async function loadOverview() {
      const sandbox = document.getElementById("sandbox-toggle").checked;
      const r = await fetch(`/api/overview?sandbox=${sandbox ? "1" : "0"}`);
      const d = await r.json();
      document.getElementById("m-agents").textContent = d.total_agents;
      document.getElementById("backend-pill").textContent = `BACKEND: ${d.backend.toUpperCase()}`;
      document.getElementById("sandbox-pill").textContent = d.sandbox_status;
      document.getElementById("m-sandbox").textContent = sandbox ? "Sandbox" : "Local Ledger";
      const resetBtn = document.getElementById("reset-btn");
      const sbToggle = document.getElementById("sandbox-toggle");
      if (d.public_demo) {
        sbToggle.checked = true;
        sbToggle.disabled = true;
        if (!d.allow_reset) {
          resetBtn.style.display = "none";
        }
      }

      const totalDec = Object.values(d.decision_counts).reduce((a, b) => a + b, 0);
      document.getElementById("m-decisions").textContent = totalDec;
      document.getElementById("m-breakdown").textContent = Object.entries(d.decision_counts).map(([k,v]) => `${k}: ${v}`).join(" | ") || "No events yet";

      document.getElementById("agents-body").innerHTML = d.agents.map(a => `
        <tr>
          <td><code>${esc(a.agent_id)}</code></td>
          <td><span class="pill ${a.enabled ? "pill-ALLOW" : "pill-BLOCK"}">${a.enabled ? "ENABLED" : "DISABLED"}</span></td>
          <td>${a.allowed_actions.map(x => `<code>${esc(x)}</code>`).join(", ")}</td>
          <td>${a.allowed_vendors.map(esc).join(", ")}</td>
          <td>$${a.max_tx_amount.toFixed(2)}</td>
          <td>$${a.spent.toFixed(2)} + $${a.reserved.toFixed(2)} / $${a.max_cumulative_amount.toFixed(2)}</td>
        </tr>
      `).join("");

      document.getElementById("audit-body").innerHTML = d.audit.map(e => `
        <tr>
          <td><code>${esc(e.timestamp)}</code></td>
          <td><code>${esc(e.agent_id)}</code></td>
          <td><code>${esc(e.action_type)}</code></td>
          <td><code>${esc(e.action_id)}</code></td>
          <td><span class="pill ${pillClass(e.decision)}">${esc(e.decision)}</span></td>
          <td><code>${esc(e.token_id)}</code></td>
          <td>${esc(e.reason)}</td>
        </tr>
      `).join("") || `<tr><td colspan="7" style="color:var(--muted);">No audit entries recorded yet.</td></tr>`;
    }

    async function runSelected() {
      const btn = document.getElementById("run-btn");
      btn.disabled = true;
      btn.textContent = "Running via MCP stdio...";
      try {
        const sandbox = document.getElementById("sandbox-toggle").checked;
        const r = await fetch("/api/demo/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scenario_id: selectedScenario, sandbox })
        });
        const d = await r.json();
        const fp = document.getElementById("final-pill");
        fp.textContent = d.final_status;
        fp.className = `pill ${pillClass(d.final_status)}`;
        document.getElementById("mcp-meta").innerHTML =
          `MCP transport: <code>${esc(d.mcp.transport)}</code> &bull; Tools discovered: <code>${esc(d.mcp.discovered_tools.join(", "))}</code> &bull; Called: <code>${esc(d.mcp.tool_called)}</code>`;
        document.getElementById("steps-box").innerHTML = d.steps.map(st => `
          <div class="step-row">
            <div>
              <div class="step-name">${esc(st.step)}</div>
              <div class="step-detail">${esc(st.detail)}</div>
            </div>
            <span class="pill ${pillClass(st.status)}">${esc(st.status)}</span>
          </div>
        `).join("");
        await loadOverview();
      } finally {
        btn.disabled = false;
        btn.textContent = "Run Selected Scenario via MCP";
      }
    }

    async function resetDemo() {
      await fetch("/api/demo/reset", { method: "POST" });
      await loadOverview();
    }

    document.getElementById("run-btn").addEventListener("click", runSelected);
    document.getElementById("reset-btn").addEventListener("click", resetDemo);
    document.getElementById("sandbox-toggle").addEventListener("change", loadOverview);

    loadScenarios();
    loadOverview();
  </script>
</body>
</html>
"""
