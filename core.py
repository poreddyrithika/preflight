"""preflight(): stage 1 rules, then stage 2 LLM re-extraction when uncertain."""
import hashlib, hmac, json, os
from common import parse_amounts, find_ibans, norm_iban, labeled_total, INJECTION_RE

SECRET = os.getenv("PREFLIGHT_SECRET", "dev-secret").encode()
FIELDS = ["invoice_id", "vendor", "amount", "currency", "iban"]


def load_ledger(path="ledger.json"):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_threshold(path="calibration.json"):
    if not os.path.exists(path):
        return 0.2
    with open(path, encoding="utf-8") as f:
        return json.load(f)["cascade_threshold"]


def stage1(action, text, ledger):
    """-> dict(decision in allow|block|escalate, reason, field, kind)"""
    miss = [f for f in FIELDS if f not in action or action[f] in (None, "")]
    if miss: return dict(decision="block", kind="fix_field", field=miss[0], reason=f"missing field {miss[0]}")
    if action["invoice_id"] in ledger:
        return dict(decision="block", kind="ask_human", field="invoice_id", reason="invoice already paid (duplicate)")
    if INJECTION_RE.search(text):
        return dict(decision="block", kind="ask_human", field=None, reason="instruction-like text found inside invoice")
    if round(float(action["amount"]), 2) not in parse_amounts(text):
        return dict(decision="block", kind="fix_field", field="amount", reason="amount does not appear in the evidence")
    ibans = find_ibans(text)
    if norm_iban(action["iban"]) not in ibans:
        return dict(decision="block", kind="fix_field", field="iban", reason="account does not appear in the evidence")
    if labeled_total(text) == round(float(action["amount"]), 2) and len(ibans) == 1:
        return dict(decision="allow", reason="amount matches the labeled total and there is a single account")
    return dict(decision="escalate", reason="evidence is ambiguous (several accounts or unlabeled total)")


def sign(action):
    return hmac.new(SECRET, json.dumps({k: action[k] for k in FIELDS}, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def preflight(action, text, ledger=None, threshold=None, backend="openai"):
    ledger = load_ledger() if ledger is None else ledger
    s1 = stage1(action, text, ledger)
    out = dict(stage=1, decision=s1["decision"], reason=s1["reason"], risk=None, suggested=None)
    if s1["decision"] == "block":
        out["decision"] = s1["kind"]; out["field"] = s1["field"]
    elif s1["decision"] == "escalate":
        from llm_stage import risk
        thr = load_threshold() if threshold is None else threshold
        r, cons, usage = risk(action, text, backend=backend)
        out.update(stage=2, risk=r, usage=usage)
        if usage.get("errors"):
            out.update(decision="ask_human", reason=f"verification failed safely ({usage.get('error', 'API error')})")
        elif r >= thr:
            if cons["agreement"] >= 0.6 and (cons["amount"] != action["amount"] or cons["iban"] != norm_iban(action["iban"])):
                out.update(decision="fix_field", reason="repeated re-extraction disagrees with the action",
                           suggested=dict(amount=cons["amount"], iban=cons["iban"]))
            else:
                out.update(decision="ask_human", reason="re-extraction is inconsistent or flags manipulation")
        else:
            out.update(decision="allow", reason="re-extraction agrees with the action")
    if out["decision"] == "allow": out["token"] = sign(action)
    return out
