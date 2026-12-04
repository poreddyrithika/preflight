"""Mock payments API for agents: machine-readable errors + signed receipts. Run: uvicorn mock_api:app --port 8000"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import time

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from audit import DEFAULT_AUDIT_PATH, log_event
from common import norm_iban, to_amount
import core
from dashboard import DASHBOARD_HTML, SCENARIOS, get_overview_data, run_mcp_scenario
from policy import DEFAULT_STATE_PATH, active_reserved_spend, idempotency_slot, load_agents, load_state, save_state
from tokens import verify_token

try:
    app = FastAPI(
        title="Agent payments (mock)",
        telemetry={"tracing": False, "metrics": False, "logs": False},
    )
except TypeError:  # FastAPI < 0.165 compatibility
    app = FastAPI(title="Agent payments (mock)")


class Pay(BaseModel):
    agent_id: str = ""
    action_type: str = "invoice.pay"
    invoice_id: str
    vendor: str
    amount: float
    currency: str = "USD"
    iban: str
    idempotency_key: str = ""
    preflight_token: str | None = None
    sandbox: bool = False


class DemoRun(BaseModel):
    scenario_id: str
    sandbox: bool = True


def err(code, field, hint, status=422):
    return JSONResponse(status_code=status, content=dict(error=dict(code=code, field=field, retryable=False, hint=hint)))


@app.get("/", response_class=HTMLResponse)
def dashboard_page():
    return DASHBOARD_HTML


@app.get("/api/overview")
def api_overview(sandbox: int = 1):
    return get_overview_data(sandbox_mode=bool(sandbox))


@app.get("/api/scenarios")
def api_scenarios():
    return {"scenarios": list(SCENARIOS.values())}


@app.post("/api/demo/run")
async def api_demo_run(body: DemoRun, request: Request):
    if body.scenario_id not in SCENARIOS:
        return err("UNKNOWN_SCENARIO", "scenario_id", "Select a valid demo scenario.", 400)
    return await run_mcp_scenario(
        body.scenario_id,
        api_base_url=str(request.base_url).rstrip("/"),
        app_ref=app,
        use_asgi_transport=(request.url.hostname == "testserver"),
        sandbox=body.sandbox,
    )


@app.post("/api/demo/reset")
def api_demo_reset():
    for path_str in (
        os.getenv("PREFLIGHT_LEDGER_PATH", "ledger.json"),
        os.getenv("PREFLIGHT_STATE_PATH", str(DEFAULT_STATE_PATH)),
        os.getenv("PREFLIGHT_AUDIT_PATH", str(DEFAULT_AUDIT_PATH)),
    ):
        p = Path(path_str)
        if p.exists():
            p.unlink()
    return {"reset": True}


@app.post("/pay")
def pay(p: Pay):
    ledger_path = os.getenv("PREFLIGHT_LEDGER_PATH", "ledger.json")
    state_path = os.getenv("PREFLIGHT_STATE_PATH")
    audit_path = os.getenv("PREFLIGHT_AUDIT_PATH")
    agents_path = os.getenv("PREFLIGHT_AGENTS_PATH")
    require_preflight = os.getenv("REQUIRE_PREFLIGHT", "1") == "1"
    receipt_secret = os.getenv("RECEIPT_SECRET", "receipt-secret").encode()

    if not p.agent_id.strip():
        log_event(agent_id="", action_type=p.action_type, decision="rejected", reason="missing agent_id at /pay", action_id=p.invoice_id, idempotency_key=p.idempotency_key, audit_path=audit_path)
        return err("MISSING_AGENT_ID", "agent_id", "Provide agent_id.", 422)
    if not p.idempotency_key.strip():
        log_event(agent_id=p.agent_id, action_type=p.action_type, decision="rejected", reason="missing idempotency_key at /pay", action_id=p.invoice_id, idempotency_key="", audit_path=audit_path)
        return err("MISSING_IDEMPOTENCY_KEY", "idempotency_key", "Provide a unique idempotency_key.", 422)

    state = load_state(state_path)
    slot = idempotency_slot(p.agent_id, p.idempotency_key)
    existing_idem = state["idempotency"].get(slot)
    if existing_idem and existing_idem.get("status") == "executed":
        log_event(agent_id=p.agent_id, action_type=p.action_type, decision="rejected", reason="duplicate idempotency_key at /pay", action_id=p.invoice_id, idempotency_key=p.idempotency_key, audit_path=audit_path)
        return err("DUPLICATE_IDEMPOTENCY_KEY", "idempotency_key", "Request with this idempotency_key already executed; do not retry.", 409)

    ledger = core.load_ledger(ledger_path)
    if p.invoice_id in ledger:
        log_event(agent_id=p.agent_id, action_type=p.action_type, decision="rejected", reason="duplicate invoice_id at /pay", action_id=p.invoice_id, idempotency_key=p.idempotency_key, audit_path=audit_path)
        return err("DUPLICATE_PAYMENT", "invoice_id", "Invoice already paid; do not retry.", 409)

    payload = {
        "invoice_id": p.invoice_id,
        "vendor": p.vendor,
        "amount": p.amount,
        "currency": p.currency,
        "iban": p.iban,
    }
    claims = None
    if require_preflight:
        if not p.preflight_token:
            log_event(agent_id=p.agent_id, action_type=p.action_type, decision="rejected", reason="missing preflight_token at /pay", action_id=p.invoice_id, idempotency_key=p.idempotency_key, audit_path=audit_path)
            return err("PREFLIGHT_REQUIRED", "preflight_token", "Call preflight_check or preflight_verify first and pass its token unchanged.", 403)
        ok, err_code, err_msg, claims = verify_token(
            p.preflight_token,
            agent_id=p.agent_id,
            action_type=p.action_type,
            payload=payload,
            idempotency_key=p.idempotency_key,
            used_jtis=set(state["used_jtis"]),
        )
        if not ok:
            status = 409 if err_code == "TOKEN_REUSED" else 403
            log_event(
                agent_id=p.agent_id,
                action_type=p.action_type,
                decision="rejected",
                reason=f"token verification failed ({err_code})",
                action_id=p.invoice_id,
                idempotency_key=p.idempotency_key,
                token_id=claims.get("jti") if claims else None,
                audit_path=audit_path,
            )
            return err(err_code, "preflight_token", err_msg, status)

    agents = load_agents(agents_path)
    agent = agents.get(p.agent_id)
    amt = to_amount(p.amount)
    if not agent or agent.get("enabled") is not True or p.action_type not in agent.get("allowed_actions", []):
        log_event(agent_id=p.agent_id, action_type=p.action_type, decision="rejected", reason="agent unauthorized at /pay", action_id=p.invoice_id, idempotency_key=p.idempotency_key, token_id=claims.get("jti") if claims else None, audit_path=audit_path)
        return err("UNAUTHORIZED_AGENT", "agent_id", "Agent is unknown, disabled, or not permitted for this action.", 403)
    if p.vendor not in agent.get("allowed_vendors", []):
        return err("UNAPPROVED_VENDOR", "vendor", "Vendor is not in agent allowlist.", 403)
    token_id = claims.get("jti") if claims else None
    spent = float(state["agent_spend"].get(p.agent_id, 0.0))
    reserved_other = active_reserved_spend(state, p.agent_id, exclude_jti=token_id)
    if amt is None or amt <= 0 or amt > float(agent["max_tx_amount"]) or spent + reserved_other + amt > float(agent["max_cumulative_amount"]):
        return err("SPENDING_LIMIT_EXCEEDED", "amount", "Transaction or cumulative spending limit exceeded.", 403)

    body = dict(
        agent_id=p.agent_id,
        action_type=p.action_type,
        invoice_id=p.invoice_id,
        vendor=p.vendor,
        amount=amt,
        currency=p.currency.upper(),
        iban=norm_iban(p.iban),
        idempotency_key=p.idempotency_key,
        paid_at=int(time.time()),
    )
    sig = hmac.new(receipt_secret, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()

    if p.sandbox:
        log_event(
            agent_id=p.agent_id,
            action_type=p.action_type,
            decision="sandbox_executed",
            reason="sandbox payment simulated without mutating ledger",
            action_id=p.invoice_id,
            idempotency_key=p.idempotency_key,
            token_id=token_id,
            audit_path=audit_path,
        )
        return dict(status="sandbox_ok", sandbox=True, receipt=body, signature=sig)

    ledger.append(p.invoice_id)
    os.makedirs(os.path.dirname(ledger_path) or ".", exist_ok=True)
    with open(ledger_path, "w", encoding="utf-8") as f:
        json.dump(ledger, f)

    state["agent_spend"][p.agent_id] = round(spent + amt, 2)
    if token_id:
        state.get("reservations", {}).pop(token_id, None)
        state["used_jtis"].append(token_id)
    state["idempotency"][slot] = {
        "status": "executed",
        "action_type": p.action_type,
        "action_id": p.invoice_id,
        "token_id": token_id,
    }
    save_state(state, state_path)

    log_event(
        agent_id=p.agent_id,
        action_type=p.action_type,
        decision="executed",
        reason="payment executed with verified preflight token",
        action_id=p.invoice_id,
        idempotency_key=p.idempotency_key,
        token_id=token_id,
        audit_path=audit_path,
    )
    return dict(status="paid", receipt=body, signature=sig)
