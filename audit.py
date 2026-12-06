"""Append-only structured JSONL audit logging for Preflight decisions and executions."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading

DEFAULT_AUDIT_PATH = Path(__file__).resolve().parent / "logs" / "audit.jsonl"
_lock = threading.Lock()


def log_event(
    *,
    agent_id: str,
    action_type: str,
    decision: str,
    reason: str,
    action_id: str | None = None,
    idempotency_key: str | None = None,
    token_id: str | None = None,
    audit_path: str | Path | None = None,
) -> dict:
    """Append one structured event line to the JSONL audit log without secrets."""
    path = Path(audit_path) if audit_path is not None else Path(os.getenv("PREFLIGHT_AUDIT_PATH", DEFAULT_AUDIT_PATH))
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": agent_id or "",
        "action_type": action_type or "",
        "decision": decision,
        "reason": reason,
        "action_id": action_id,
        "idempotency_key": idempotency_key or "",
        "token_id": token_id,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, sort_keys=True)
    max_lines = int(os.getenv("PREFLIGHT_AUDIT_MAX_LINES", "0") or "0")
    with _lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if max_lines > 0:
            existing = path.read_text(encoding="utf-8").splitlines()
            if len(existing) > max_lines:
                path.write_text("\n".join(existing[-max_lines:]) + "\n", encoding="utf-8")
    return entry
