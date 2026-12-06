"""Mock payments API for agents: machine-readable errors + signed receipts. Run: uvicorn mock_api:app --port 8000"""
from collections import defaultdict, deque
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import threading
import time

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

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

_rate_lock = threading.Lock()
_rate_buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)


def _is_public_demo() -> bool:
    return os.getenv("PREFLIGHT_PUBLIC_DEMO", "0") == "1"


def _force_sandbox() -> bool:
    return _is_public_demo() or os.getenv("PREFLIGHT_FORCE_SANDBOX", "0") == "1"


def _allow_reset() -> bool:
    default = "0" if _is_public_demo() else "1"
    return os.getenv("PREFLIGHT_ALLOW_RESET", default) == "1"


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()[:64]
    return request.client.host if request.client else "unknown"


def _check_rate_limit(request: Request, bucket: str, limit_per_min: int) -> JSONResponse | None:
    if os.getenv("PREFLIGHT_DISABLE_RATE_LIMIT", "0") == "1":
        return None
    if request.url.hostname == "testserver" and not _is_public_demo():
        return None
    now = time.monotonic()
    key = (_client_ip(request), bucket)
    with _rate_lock:
        q = _rate_buckets[key]
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= limit_per_min:
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": "60"},
                content=dict(error=dict(code="RATE_LIMITED", field=None, retryable=True, hint="Too many requests; wait briefly and retry.")),
            )
        q.append(now)
    return None


class Pay(BaseModel):
    agent_id: str = Field(default="", max_length=128)
    action_type: str = Field(default="invoice.pay", max_length=64)
    invoice_id: str = Field(..., min_length=1, max_length=128)
    vendor: str = Field(..., min_length=1, max_length=128)
    amount: float
    currency: str = Field(default="USD", min_length=1, max_length=16)
    iban: str = Field(..., min_length=4, max_length=64)
    idempotency_key: str = Field(default="", max_length=128)
    preflight_token: str | None = Field(default=None, max_length=4096)
    sandbox: bool = False


class DemoRun(BaseModel):
    scenario_id: str = Field(..., min_length=1, max_length=64)
    sandbox: bool = True


def err(code, field, hint, status=422):
    return JSONResponse(status_code=status, content=dict(error=dict(code=code, field=field, retryable=False, hint=hint)))


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "preflight",
        "mode": "sandbox",
        "public_demo": _is_public_demo(),
        "sandbox_forced": _force_sandbox(),
    }


@app.get("/", response_class=HTMLResponse)
def dashboard_page(request: Request):
    limited = _check_rate_limit(request, "read", int(os.getenv("PREFLIGHT_READ_RPM", "120")))
    if limited:
        return limited
    return DASHBOARD_HTML


@app.get("/api/overview")
def api_overview(request: Request, sandbox: int = 1):
    limited = _check_rate_limit(request, "read", int(os.getenv("PREFLIGHT_READ_RPM", "120")))
    if limited:
        return limited
    effective_sandbox = True if _force_sandbox() else bool(sandbox)
    return get_overview_data(sandbox_mode=effective_sandbox)


@app.get("/api/scenarios")
def api_scenarios(request: Request):
    limited = _check_rate_limit(request, "read", int(os.getenv("PREFLIGHT_READ_RPM", "120")))
    if limited:
        return limited
    return {"scenarios": list(SCENARIOS.values())}


@app.post("/api/demo/run")
async def api_demo_run(body: DemoRun, request: Request):
    limited = _check_rate_limit(request, "write", int(os.getenv("PREFLIGHT_WRITE_RPM", "40")))
    if limited:
        return limited
    if body.scenario_id not in SCENARIOS:
        return err("UNKNOWN_SCENARIO", "scenario_id", "Select a valid demo scenario.", 400)
    effective_sandbox = True if _force_sandbox() else body.sandbox
    host = request.url.hostname or ""
    if host == "testserver":
        api_base = "http://testserver"
        use_asgi = True
    elif host in ("127.0.0.1", "localhost"):
        api_base = str(request.base_url).rstrip("/")
        use_asgi = False
    else:
        api_base = f"http://127.0.0.1:{os.getenv('PORT', '8000')}"
        use_asgi = False
    try:
        return await run_mcp_scenario(
            body.scenario_id,
            api_base_url=api_base,
            app_ref=app,
            use_asgi_transport=use_asgi,
            sandbox=effective_sandbox,
        )
    except Exception:
        return err("DEMO_EXECUTION_ERROR", None, "Scenario execution failed safely on server.", 500)


@app.post("/api/demo/reset")
def api_demo_reset(request: Request):
    limited = _check_rate_limit(request, "write", int(os.getenv("PREFLIGHT_WRITE_RPM", "40")))
    if limited:
        return limited
    admin_key = os.getenv("PREFLIGHT_ADMIN_KEY", "")
    supplied = request.headers.get("x-admin-key", "")
    if not _allow_reset() and not (admin_key and hmac.compare_digest(supplied, admin_key)):
        return err("ADMIN_RESET_DISABLED", None, "Demo state reset is disabled on the public sandbox deployment.", 403)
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
def pay(p: Pay, request: Request):
    limited = _check_rate_limit(request, "write", int(os.getenv("PREFLIGHT_WRITE_RPM", "40")))
    if limited:
        return limited
    if _force_sandbox() and not p.sandbox:
        return err("SANDBOX_ONLY", "sandbox", "Public deployment operates strictly in sandbox mode.", 403)
    if not math.isfinite(p.amount) or p.amount <= 0 or p.amount > 1_000_000:
        return err("INVALID_AMOUNT", "amount", "Amount must be finite and within allowed bounds.", 422)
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
        if _is_public_demo() and token_id and token_id in state.get("reservations", {}):
            state["reservations"].pop(token_id, None)
            save_state(state, state_path)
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
