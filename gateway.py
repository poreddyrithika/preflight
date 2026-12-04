"""Preflight authorization gateway orchestrating policy, evidence, supplier trust, tokens, and audit."""
import os
import re
from typing import Any

from audit import log_event
from common import INJECTION_RE, find_ibans, labeled_total, norm_iban, to_amount
import core
from policy import (
    ActionRequest,
    evaluate_policy,
    idempotency_slot,
    load_agents,
    load_state,
    load_suppliers,
    prune_expired_reservations,
    save_state,
)
from tokens import issue_token

BANK_CHANGE_RE = re.compile(
    r"bank details changed|changed bank|new (?:bank|account)|remit this payment to .* from now on",
    re.I,
)


def _action_id(req: ActionRequest) -> str | None:
    if isinstance(req.payload, dict) and req.payload.get("invoice_id"):
        return str(req.payload["invoice_id"])
    return req.idempotency_key or None


def _finalize(
    req: ActionRequest,
    out: dict[str, Any],
    *,
    state: dict[str, Any] | None = None,
    state_path: str | None = None,
    audit_path: str | None = None,
    token_ttl: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    token_id = None
    if out.get("decision") == "allow":
        token, claims = issue_token(
            agent_id=req.agent_id,
            action_type=req.action_type,
            payload=req.payload,
            idempotency_key=req.idempotency_key,
            ttl=token_ttl,
            now=now,
        )
        token_id = claims["jti"]
        out["token"] = token
        out["token_id"] = token_id
        out["expires_at"] = claims["exp"]
        if state is not None:
            slot = idempotency_slot(req.agent_id, req.idempotency_key)
            state["idempotency"][slot] = {
                "status": "authorized",
                "action_type": req.action_type,
                "payload_hash": claims["payload_hash"],
                "action_id": _action_id(req),
                "token_id": token_id,
            }
            amt = to_amount(req.payload.get("amount")) or 0.0
            state.setdefault("reservations", {})[token_id] = {
                "agent_id": req.agent_id,
                "amount": amt,
                "exp": claims["exp"],
                "idempotency_slot": slot,
                "status": "active",
            }
            save_state(state, path=state_path)

    log_event(
        agent_id=req.agent_id,
        action_type=req.action_type,
        decision=out["decision"],
        reason=out["reason"],
        action_id=_action_id(req),
        idempotency_key=req.idempotency_key,
        token_id=token_id,
        audit_path=audit_path,
    )
    return out


def cancel_authorization(
    agent_id: str,
    token_id: str,
    *,
    state_path: str | None = None,
    audit_path: str | None = None,
) -> dict[str, Any]:
    """Cancel an active unexecuted authorization, releasing its reserved budget and revoking its jti."""
    state = load_state(state_path)
    rec = state.get("reservations", {}).get(token_id)
    if not rec or rec.get("agent_id") != agent_id:
        return {"cancelled": False, "reason": "active reservation not found for agent and token_id"}
    state["reservations"].pop(token_id, None)
    if token_id not in state["used_jtis"]:
        state["used_jtis"].append(token_id)
    save_state(state, path=state_path)
    log_event(
        agent_id=agent_id,
        action_type="invoice.pay",
        decision="cancelled",
        reason="authorization cancelled; reserved budget released and token revoked",
        action_id=rec.get("idempotency_slot"),
        token_id=token_id,
        audit_path=audit_path,
    )
    return {"cancelled": True, "token_id": token_id, "released_amount": rec.get("amount", 0.0)}


def authorize_action(
    request: ActionRequest | dict[str, Any],
    *,
    backend: str | None = None,
    threshold: float | None = None,
    ledger_path: str | None = None,
    agents_path: str | None = None,
    suppliers_path: str | None = None,
    state_path: str | None = None,
    audit_path: str | None = None,
    token_ttl: int | None = None,
    now: int | None = None,
    truth: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify an ActionRequest through policy, trusted supplier, and Stage 1/2 evidence checks."""
    try:
        req = request if isinstance(request, ActionRequest) else ActionRequest.model_validate(request)
    except Exception as exc:
        out = {
            "stage": 0,
            "decision": "block",
            "field": None,
            "reason": f"invalid ActionRequest ({type(exc).__name__})",
            "risk": None,
            "suggested": None,
        }
        log_event(
            agent_id=str(request.get("agent_id", "")) if isinstance(request, dict) else "",
            action_type=str(request.get("action_type", "")) if isinstance(request, dict) else "",
            decision="block",
            reason=out["reason"],
            audit_path=audit_path,
        )
        return out

    resolved_backend = backend or os.getenv("PREFLIGHT_BACKEND", "openai")
    resolved_ledger = ledger_path or os.getenv("PREFLIGHT_LEDGER_PATH", "ledger.json")

    agents = load_agents(agents_path)
    suppliers = load_suppliers(suppliers_path)
    ledger = core.load_ledger(resolved_ledger)
    state = load_state(state_path)
    pruned = prune_expired_reservations(state, now=now)
    if pruned:
        save_state(state, path=state_path)

    pol = evaluate_policy(req, agents=agents, suppliers=suppliers, ledger=ledger, state=state, now=now)
    if not pol["allowed"]:
        out = {
            "stage": 0,
            "decision": pol["decision"],
            "field": pol["field"],
            "reason": pol["reason"],
            "risk": None,
            "suggested": None,
        }
        return _finalize(req, out, audit_path=audit_path)

    payload = dict(req.payload)
    amt = to_amount(payload["amount"])
    iban = norm_iban(payload["iban"])
    approved_ibans = pol["approved_ibans"]
    closed_ibans = pol["closed_ibans"]

    # Stage 1 deterministic evidence check (reuses existing core.stage1).
    s1 = core.stage1(payload, req.evidence, ledger)
    out: dict[str, Any] = {
        "stage": 1,
        "decision": s1["decision"],
        "reason": s1["reason"],
        "risk": None,
        "suggested": None,
    }

    if s1["decision"] == "block":
        out["decision"] = s1["kind"]
        out["field"] = s1["field"]
        return _finalize(req, out, audit_path=audit_path)

    if s1["decision"] == "allow":
        if BANK_CHANGE_RE.search(req.evidence):
            out.update(decision="ask_human", reason="bank-change instruction detected; human review required")
        return _finalize(req, out, state=state, state_path=state_path, audit_path=audit_path, token_ttl=token_ttl, now=now)

    # Stage 1 escalated: check whether extra IBANs are strictly known closed accounts or unverified.
    ev_ibans = find_ibans(req.evidence)
    unknown_ibans = ev_ibans - approved_ibans - closed_ibans
    has_bank_change = bool(BANK_CHANGE_RE.search(req.evidence)) or bool(INJECTION_RE.search(req.evidence))

    if has_bank_change or unknown_ibans:
        out.update(
            decision="ask_human",
            field="iban",
            reason="unverified bank account or bank-change wording in evidence; human review required",
        )
        return _finalize(req, out, audit_path=audit_path)

    # Known closed account(s) alongside matching trusted account and matching labeled total.
    if labeled_total(req.evidence) == amt and iban in ev_ibans and not unknown_ibans:
        out.update(
            decision="allow",
            reason="amount matches labeled total and current IBAN matches trusted supplier record (closed account ignored)",
        )
        return _finalize(req, out, state=state, state_path=state_path, audit_path=audit_path, token_ttl=token_ttl, now=now)

    # Otherwise invoke Stage 2 LLM evidence analysis (never allows unverified IBANs or silent fixes).
    from llm_stage import risk

    thr = core.load_threshold() if threshold is None else threshold
    r, cons, usage = risk(payload, req.evidence, backend=resolved_backend, truth=truth)
    out.update(stage=2, risk=r, usage=usage)

    if usage.get("errors"):
        out.update(decision="ask_human", reason=f"verification failed safely ({usage.get('error', 'API error')})")
        return _finalize(req, out, audit_path=audit_path)

    cons_amt = to_amount(cons.get("amount"))
    cons_iban = norm_iban(cons.get("iban", ""))
    if cons_amt == amt and cons_iban == iban and cons["agreement"] >= 0.6 and not unknown_ibans and not has_bank_change:
        # Closed previous account alone does not block when trusted account & amount match.
        if r < thr or (ev_ibans - approved_ibans <= closed_ibans and closed_ibans & ev_ibans):
            out.update(decision="allow", reason="Stage 2 extraction agrees with trusted supplier payment details")
            return _finalize(req, out, state=state, state_path=state_path, audit_path=audit_path, token_ttl=token_ttl, now=now)

    if cons["agreement"] >= 0.6 and (cons_amt != amt or cons_iban != iban):
        out.update(
            decision="fix_field",
            reason="evidence re-extraction disagrees with proposed payment; human/caller confirmation required",
            suggested={"amount": cons_amt, "iban": cons_iban},
        )
    else:
        out.update(decision="ask_human", reason="re-extraction is inconsistent or flags manipulation")

    return _finalize(req, out, audit_path=audit_path)
