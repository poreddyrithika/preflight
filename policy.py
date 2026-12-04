"""Generic ActionRequest model, agent/supplier registries, and deterministic policy engine."""
import json
import os
from pathlib import Path
import time
from typing import Any

from pydantic import BaseModel, Field

from common import norm_iban, to_amount

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_AGENTS_PATH = BASE_DIR / "config" / "agents.json"
DEFAULT_SUPPLIERS_PATH = BASE_DIR / "config" / "suppliers.json"
DEFAULT_STATE_PATH = BASE_DIR / "state" / "gateway_state.json"
SUPPORTED_ACTIONS = {"invoice.pay"}
INVOICE_FIELDS = ("invoice_id", "vendor", "amount", "currency", "iban")


class ActionRequest(BaseModel):
    """Structured gateway request for verifying an agent action before execution."""

    agent_id: str = ""
    action_type: str = ""
    payload: dict[str, Any] = Field(default_factory=dict)
    evidence: str = ""
    idempotency_key: str = ""


def _load_json(path: str | Path, default: Any) -> Any:
    p = Path(path)
    if not p.exists():
        return default
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def load_agents(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    p = path if path is not None else os.getenv("PREFLIGHT_AGENTS_PATH", DEFAULT_AGENTS_PATH)
    return _load_json(p, {})


def load_suppliers(path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    p = path if path is not None else os.getenv("PREFLIGHT_SUPPLIERS_PATH", DEFAULT_SUPPLIERS_PATH)
    return _load_json(p, {})


def load_state(path: str | Path | None = None) -> dict[str, Any]:
    p = path if path is not None else os.getenv("PREFLIGHT_STATE_PATH", DEFAULT_STATE_PATH)
    data = _load_json(p, {})
    if not isinstance(data, dict):
        data = {}
    return {
        "agent_spend": dict(data.get("agent_spend", {})),
        "idempotency": dict(data.get("idempotency", {})),
        "used_jtis": list(data.get("used_jtis", [])),
        "reservations": dict(data.get("reservations", {})),
    }


def prune_expired_reservations(state: dict[str, Any], now: int | None = None) -> int:
    """Remove expired budget reservations so unexecuted expired tokens do not lock budget."""
    cur = int(time.time()) if now is None else int(now)
    res_map = state.setdefault("reservations", {})
    expired = [jti for jti, rec in res_map.items() if cur >= int(rec.get("exp", 0))]
    for jti in expired:
        res_map.pop(jti, None)
    return len(expired)


def active_reserved_spend(
    state: dict[str, Any],
    agent_id: str,
    *,
    exclude_jti: str | None = None,
    now: int | None = None,
) -> float:
    """Prune expired reservations and return active reserved spend for an agent."""
    prune_expired_reservations(state, now=now)
    total = 0.0
    for jti, rec in state.get("reservations", {}).items():
        if jti == exclude_jti:
            continue
        if rec.get("agent_id") == agent_id and rec.get("status", "active") == "active":
            total += float(rec.get("amount", 0.0))
    return round(total, 2)


def save_state(state: dict[str, Any], path: str | Path | None = None) -> None:
    p = Path(path) if path is not None else Path(os.getenv("PREFLIGHT_STATE_PATH", DEFAULT_STATE_PATH))
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)


def idempotency_slot(agent_id: str, idempotency_key: str) -> str:
    return f"{agent_id}:{idempotency_key}"


def _deny(reason: str, decision: str = "block", field: str | None = None) -> dict[str, Any]:
    return {"allowed": False, "decision": decision, "field": field, "reason": reason}


def evaluate_policy(
    req: ActionRequest,
    *,
    agents: dict[str, dict[str, Any]],
    suppliers: dict[str, dict[str, Any]],
    ledger: list[str],
    state: dict[str, Any],
    now: int | None = None,
) -> dict[str, Any]:
    """Run deterministic authorization, spending, evidence, idempotency, and supplier checks."""
    if not req.agent_id or not req.agent_id.strip():
        return _deny("missing agent_id (fail closed)")
    if not req.action_type or not req.action_type.strip():
        return _deny("missing action_type (fail closed)")
    if not req.idempotency_key or not req.idempotency_key.strip():
        return _deny("missing idempotency_key (fail closed)")
    if not req.evidence or not req.evidence.strip():
        return _deny("missing required evidence (fail closed)")
    if not isinstance(req.payload, dict) or not req.payload:
        return _deny("missing action payload (fail closed)")

    agent = agents.get(req.agent_id)
    if not agent:
        return _deny(f"unknown agent '{req.agent_id}'")
    if agent.get("enabled") is not True:
        return _deny(f"agent '{req.agent_id}' is disabled")
    if req.action_type not in agent.get("allowed_actions", []):
        return _deny(f"agent '{req.agent_id}' is not authorized for action '{req.action_type}'")
    if req.action_type not in SUPPORTED_ACTIONS:
        return _deny(f"action_type '{req.action_type}' is not implemented")

    slot = idempotency_slot(req.agent_id, req.idempotency_key)
    if slot in state.get("idempotency", {}):
        return _deny("duplicate idempotency_key: action already authorized or executed", field="idempotency_key")

    payload = req.payload
    for f in INVOICE_FIELDS:
        if f not in payload or payload[f] in (None, ""):
            return _deny(f"missing field {f}", decision="fix_field", field=f)

    amt = to_amount(payload.get("amount"))
    if amt is None or amt <= 0:
        return _deny("amount must be a positive number", decision="fix_field", field="amount")

    invoice_id = str(payload["invoice_id"])
    vendor = str(payload["vendor"])
    iban = norm_iban(payload["iban"])

    if invoice_id in ledger:
        return _deny("invoice already paid (duplicate)", decision="ask_human", field="invoice_id")

    if vendor not in agent.get("allowed_vendors", []):
        return _deny(f"vendor '{vendor}' is not in agent allowlist", field="vendor")

    max_tx = agent.get("max_tx_amount")
    max_cum = agent.get("max_cumulative_amount")
    if max_tx is None or max_cum is None:
        return _deny("agent spending limits are not configured (fail closed)")

    if amt > float(max_tx):
        return _deny(f"amount {amt:.2f} exceeds per-transaction limit {float(max_tx):.2f}", field="amount")

    spent = float(state.get("agent_spend", {}).get(req.agent_id, 0.0))
    reserved = active_reserved_spend(state, req.agent_id, now=now)
    if spent + reserved + amt > float(max_cum):
        return _deny(
            f"cumulative spend + active reservations {spent + reserved + amt:.2f} exceeds limit {float(max_cum):.2f}",
            field="amount",
        )

    supplier = suppliers.get(vendor)
    if not supplier:
        return _deny(
            f"vendor '{vendor}' has no trusted supplier bank record; human review required",
            decision="ask_human",
            field="vendor",
        )
    approved_ibans = {norm_iban(x) for x in supplier.get("approved_ibans", [])}
    if not approved_ibans or iban not in approved_ibans:
        return _deny(
            "bank account does not match trusted supplier records; human review required",
            decision="ask_human",
            field="iban",
        )

    return {
        "allowed": True,
        "agent": agent,
        "supplier": supplier,
        "approved_ibans": approved_ibans,
        "closed_ibans": {norm_iban(x) for x in supplier.get("closed_ibans", [])},
    }
