FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PREFLIGHT_BACKEND=mock \
    PREFLIGHT_PUBLIC_DEMO=1 \
    PREFLIGHT_FORCE_SANDBOX=1 \
    PREFLIGHT_ALLOW_RESET=0 \
    PREFLIGHT_TOKEN_TTL=30 \
    PREFLIGHT_AUDIT_MAX_LINES=300 \
    PREFLIGHT_LEDGER_PATH=/tmp/preflight_ledger.json \
    PREFLIGHT_STATE_PATH=/tmp/preflight_state.json \
    PREFLIGHT_AUDIT_PATH=/tmp/preflight_audit.jsonl

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["sh", "-c", "uvicorn mock_api:app --host 0.0.0.0 --port ${PORT:-8000}"]
