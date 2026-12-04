"""HMAC-SHA256 action-bound authorization tokens with expiry and replay protection."""
import base64
import hashlib
import hmac
import json
import os
import time
import uuid

from common import norm_iban

DEFAULT_TTL = int(os.getenv("PREFLIGHT_TOKEN_TTL", "300"))


def _get_secret(secret: bytes | None = None) -> bytes:
    if secret is not None:
        return secret
    return os.getenv("PREFLIGHT_SECRET", "dev-secret").encode()


def canonical_payload(action_type: str, payload: dict) -> dict:
    """Normalize known action payloads so formatting differences don't break hash matching."""
    if action_type == "invoice.pay":
        return {
            "invoice_id": str(payload.get("invoice_id", "")),
            "vendor": str(payload.get("vendor", "")),
            "amount": round(float(payload["amount"]), 2),
            "currency": str(payload.get("currency", "USD")).upper(),
            "iban": norm_iban(payload.get("iban", "")),
        }
    return dict(payload)


def hash_payload(action_type: str, payload: dict) -> str:
    body = canonical_payload(action_type, payload)
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def issue_token(
    agent_id: str,
    action_type: str,
    payload: dict,
    idempotency_key: str = "",
    ttl: int | None = None,
    now: int | None = None,
    secret: bytes | None = None,
) -> tuple[str, dict]:
    """Issue an expiring HMAC token bound to agent_id, action_type, payload, and jti."""
    issued_at = int(time.time()) if now is None else int(now)
    lifetime = DEFAULT_TTL if ttl is None else int(ttl)
    claims = {
        "jti": uuid.uuid4().hex,
        "agent_id": agent_id,
        "action_type": action_type,
        "payload_hash": hash_payload(action_type, payload),
        "idempotency_key": idempotency_key,
        "iat": issued_at,
        "exp": issued_at + lifetime,
    }
    encoded = _b64e(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(_get_secret(secret), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}", claims


def verify_token(
    token: str | None,
    agent_id: str,
    action_type: str,
    payload: dict,
    idempotency_key: str | None = None,
    now: int | None = None,
    used_jtis: set[str] | list[str] | None = None,
    secret: bytes | None = None,
) -> tuple[bool, str | None, str | None, dict | None]:
    """Verify HMAC signature, expiry, agent_id, action_type, payload hash, and single-use jti."""
    if not token or not isinstance(token, str) or "." not in token:
        return False, "INVALID_TOKEN", "Authorization token is missing or malformed.", None
    encoded, sig = token.rsplit(".", 1)
    expected_sig = hmac.new(_get_secret(secret), encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False, "INVALID_TOKEN", "Authorization token signature check failed.", None
    try:
        claims = json.loads(_b64d(encoded).decode("utf-8"))
    except Exception:
        return False, "INVALID_TOKEN", "Authorization token payload could not be decoded.", None
    if not isinstance(claims, dict):
        return False, "INVALID_TOKEN", "Authorization token claims must be a JSON object.", None

    cur = int(time.time()) if now is None else int(now)
    exp = claims.get("exp")
    iat = claims.get("iat")
    if not isinstance(exp, (int, float)) or not isinstance(iat, (int, float)):
        return False, "INVALID_TOKEN", "Authorization token timestamps are missing.", None
    if cur >= exp:
        return False, "EXPIRED_TOKEN", "Authorization token has expired; call preflight again.", claims
    if iat > cur + 5:
        return False, "INVALID_TOKEN", "Authorization token issued-at timestamp is invalid.", claims

    if claims.get("agent_id") != agent_id:
        return False, "TOKEN_MISMATCH", "Token agent_id does not match the caller.", claims
    if claims.get("action_type") != action_type:
        return False, "TOKEN_MISMATCH", "Token action_type does not match the requested action.", claims
    try:
        expected_hash = hash_payload(action_type, payload)
    except Exception:
        return False, "TOKEN_MISMATCH", "Action payload could not be hashed for token verification.", claims
    if not hmac.compare_digest(str(claims.get("payload_hash", "")), expected_hash):
        return False, "TOKEN_MISMATCH", "Token payload hash does not match the submitted payload.", claims
    if idempotency_key is not None and claims.get("idempotency_key") != idempotency_key:
        return False, "TOKEN_MISMATCH", "Token idempotency_key does not match the request.", claims

    jti = claims.get("jti")
    if not jti or not isinstance(jti, str):
        return False, "INVALID_TOKEN", "Authorization token is missing a unique identifier.", claims
    if used_jtis is not None and jti in used_jtis:
        return False, "TOKEN_REUSED", "Authorization token has already been used.", claims

    return True, None, None, claims
