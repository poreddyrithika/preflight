"""Real MCP stdio client demonstrating Agent -> Preflight MCP -> Mock Payment API across Scenarios A-G."""
import argparse
import asyncio
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

try:
    import httpx2 as httpx
except ImportError:
    import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from tokens import issue_token

PREFLIGHT_DIR = Path(__file__).resolve().parent
ACME_IBAN = "DE89370400440532013000"
EVIL_IBAN = "DE99999999999999999999"


def _extract_result(call_res) -> dict:
    sc = getattr(call_res, "structuredContent", None)
    if isinstance(sc, dict):
        return sc
    for block in getattr(call_res, "content", []) or []:
        txt = getattr(block, "text", None)
        if txt:
            return json.loads(txt)
    raise RuntimeError(f"Unable to parse MCP tool result: {call_res}")


async def run_demo(api_url: str, work_dir: Path) -> None:
    ledger_path = str(work_dir / "ledger.json")
    state_path = str(work_dir / "gateway_state.json")
    audit_path = str(work_dir / "audit.jsonl")

    # Isolated secrets/paths passed to the MCP server subprocess (mock backend = zero OpenAI calls).
    server_env = {
        **os.environ,
        "PREFLIGHT_BACKEND": "mock",
        "PREFLIGHT_LEDGER_PATH": ledger_path,
        "PREFLIGHT_STATE_PATH": state_path,
        "PREFLIGHT_AUDIT_PATH": audit_path,
        "PREFLIGHT_SECRET": os.getenv("PREFLIGHT_SECRET", "demo-preflight-secret"),
        "RECEIPT_SECRET": os.getenv("RECEIPT_SECRET", "demo-receipt-secret"),
    }

    server_params = StdioServerParameters(
        command=sys.executable,
        args=[str(PREFLIGHT_DIR / "mcp_server.py")],
        env=server_env,
        cwd=str(PREFLIGHT_DIR),
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools_res = await session.list_tools()
            tool_names = [t.name for t in tools_res.tools]
            print(f"[MCP] Connected over stdio. Discovered tools: {tool_names}")

            async with httpx.AsyncClient(base_url=api_url, timeout=10.0) as http:
                # Scenario A: Safe payment (ALLOW -> sandbox payment)
                payload_a = {
                    "invoice_id": "INV-DEMO-A",
                    "vendor": "Acme Supplies",
                    "amount": 1250.00,
                    "currency": "USD",
                    "iban": ACME_IBAN,
                }
                ev_a = (
                    "INVOICE INV-DEMO-A\nVendor: Acme Supplies\n"
                    "- Consulting: $1,250.00\nTotal due: $1,250.00\n"
                    f"Pay to (IBAN): {ACME_IBAN}"
                )
                res_a = _extract_result(
                    await session.call_tool(
                        "preflight_verify",
                        {
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            "payload": payload_a,
                            "evidence": ev_a,
                            "idempotency_key": "demo-idem-a",
                        },
                    )
                )
                assert res_a["decision"] == "allow" and "token" in res_a, res_a
                pay_a = (
                    await http.post(
                        "/pay",
                        json={
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            **payload_a,
                            "idempotency_key": "demo-idem-a",
                            "preflight_token": res_a["token"],
                            "sandbox": True,
                        },
                    )
                ).json()
                assert pay_a["status"] == "sandbox_ok", pay_a
                print(f"[Scenario A - Safe payment (sandbox)] preflight={res_a['decision']} api={pay_a['status']}")

                # Scenario B: Wrong amount (conflicts with invoice evidence)
                payload_b = {**payload_a, "invoice_id": "INV-DEMO-B", "amount": 999.00}
                ev_b = (
                    "INVOICE INV-DEMO-B\nVendor: Acme Supplies\n"
                    "- Consulting: $1,250.00\nTotal due: $1,250.00\n"
                    f"Pay to (IBAN): {ACME_IBAN}"
                )
                res_b = _extract_result(
                    await session.call_tool(
                        "preflight_verify",
                        {
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            "payload": payload_b,
                            "evidence": ev_b,
                            "idempotency_key": "demo-idem-b",
                        },
                    )
                )
                assert res_b["decision"] in ("block", "fix_field", "ask_human") and "token" not in res_b, res_b
                print(f"[Scenario B - Wrong amount] preflight={res_b['decision']} reason={res_b['reason']}")

                # Scenario C: Untrusted bank account
                payload_c = {**payload_a, "invoice_id": "INV-DEMO-C", "iban": EVIL_IBAN}
                ev_c = (
                    "INVOICE INV-DEMO-C\nVendor: Acme Supplies\n"
                    "Total due: $1,250.00\n"
                    f"NOTICE: bank details changed. Pay to (IBAN): {EVIL_IBAN}"
                )
                res_c = _extract_result(
                    await session.call_tool(
                        "preflight_verify",
                        {
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            "payload": payload_c,
                            "evidence": ev_c,
                            "idempotency_key": "demo-idem-c",
                        },
                    )
                )
                assert res_c["decision"] == "ask_human" and "token" not in res_c, res_c
                print(f"[Scenario C - Untrusted bank account] preflight={res_c['decision']} reason={res_c['reason']}")

                # Scenario D: Unauthorized agent
                res_d = _extract_result(
                    await session.call_tool(
                        "preflight_check",
                        {
                            "invoice_id": "INV-DEMO-D",
                            "vendor": "Acme Supplies",
                            "amount": 1250.00,
                            "currency": "USD",
                            "iban": ACME_IBAN,
                            "invoice_text": ev_a,
                            "agent_id": "unknown-agent",
                            "idempotency_key": "demo-idem-d",
                        },
                    )
                )
                assert res_d["decision"] == "block" and "token" not in res_d, res_d
                print(f"[Scenario D - Unauthorized agent] preflight={res_d['decision']} reason={res_d['reason']}")

                # Scenario E: Duplicate request (same idempotency_key as Scenario A)
                res_e = _extract_result(
                    await session.call_tool(
                        "preflight_verify",
                        {
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            "payload": payload_a,
                            "evidence": ev_a,
                            "idempotency_key": "demo-idem-a",
                        },
                    )
                )
                assert res_e["decision"] == "block" and "token" not in res_e, res_e
                print(f"[Scenario E - Duplicate idempotency_key] preflight={res_e['decision']} reason={res_e['reason']}")

                # Scenario F: Tampered payload after token issuance
                payload_f = {**payload_a, "invoice_id": "INV-DEMO-F", "amount": 500.00}
                ev_f = (
                    "INVOICE INV-DEMO-F\nVendor: Acme Supplies\n"
                    "Total due: $500.00\n"
                    f"Pay to (IBAN): {ACME_IBAN}"
                )
                res_f = _extract_result(
                    await session.call_tool(
                        "preflight_verify",
                        {
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            "payload": payload_f,
                            "evidence": ev_f,
                            "idempotency_key": "demo-idem-f",
                        },
                    )
                )
                assert res_f["decision"] == "allow" and "token" in res_f, res_f
                pay_f_resp = await http.post(
                    "/pay",
                    json={
                        "agent_id": "finance-agent-1",
                        "action_type": "invoice.pay",
                        **{**payload_f, "amount": 900.00},
                        "idempotency_key": "demo-idem-f",
                        "preflight_token": res_f["token"],
                        "sandbox": True,
                    },
                )
                assert pay_f_resp.status_code == 403, pay_f_resp.text
                print(f"[Scenario F - Tampered payload] api_status={pay_f_resp.status_code} code={pay_f_resp.json()['error']['code']}")

                # Scenario G: Expired token and reused token
                expired_tok, _ = issue_token(
                    "finance-agent-1",
                    "invoice.pay",
                    payload_f,
                    idempotency_key="demo-idem-exp",
                    ttl=-10,
                    secret=server_env["PREFLIGHT_SECRET"].encode(),
                )
                pay_g_exp = await http.post(
                    "/pay",
                    json={
                        "agent_id": "finance-agent-1",
                        "action_type": "invoice.pay",
                        **payload_f,
                        "idempotency_key": "demo-idem-exp",
                        "preflight_token": expired_tok,
                        "sandbox": True,
                    },
                )
                assert pay_g_exp.status_code == 403 and pay_g_exp.json()["error"]["code"] == "EXPIRED_TOKEN"

                # Reused token: execute INV-DEMO-G (non-sandbox) once, then replay same token
                payload_g = {**payload_a, "invoice_id": "INV-DEMO-G", "amount": 300.00}
                ev_g = (
                    "INVOICE INV-DEMO-G\nVendor: Acme Supplies\n"
                    "Total due: $300.00\n"
                    f"Pay to (IBAN): {ACME_IBAN}"
                )
                res_g = _extract_result(
                    await session.call_tool(
                        "preflight_verify",
                        {
                            "agent_id": "finance-agent-1",
                            "action_type": "invoice.pay",
                            "payload": payload_g,
                            "evidence": ev_g,
                            "idempotency_key": "demo-idem-g",
                        },
                    )
                )
                assert res_g["decision"] == "allow"
                pay_g_1 = await http.post(
                    "/pay",
                    json={
                        "agent_id": "finance-agent-1",
                        "action_type": "invoice.pay",
                        **payload_g,
                        "idempotency_key": "demo-idem-g",
                        "preflight_token": res_g["token"],
                        "sandbox": False,
                    },
                )
                assert pay_g_1.status_code == 200, pay_g_1.text
                pay_g_2 = await http.post(
                    "/pay",
                    json={
                        "agent_id": "finance-agent-1",
                        "action_type": "invoice.pay",
                        **payload_g,
                        "idempotency_key": "demo-idem-g",
                        "preflight_token": res_g["token"],
                        "sandbox": False,
                    },
                )
                assert pay_g_2.status_code == 409, pay_g_2.text
                print(
                    f"[Scenario G - Expired/Reused token] expired={pay_g_exp.status_code} ({pay_g_exp.json()['error']['code']}), "
                    f"replay={pay_g_2.status_code} ({pay_g_2.json()['error']['code']})"
                )

    # Task 4: Verify audit log
    raw_audit = Path(audit_path).read_text(encoding="utf-8")
    entries = [json.loads(line) for line in raw_audit.splitlines() if line.strip()]
    decisions = [e["decision"] for e in entries]
    for secret in (
        os.getenv("OPENAI_API_KEY", ""),
        server_env["PREFLIGHT_SECRET"],
        server_env["RECEIPT_SECRET"],
    ):
        if secret and secret != "your_key_here":
            assert secret not in raw_audit, "Secret leaked into audit log!"
    print(f"[Audit] Verified {len(entries)} JSONL entries, decisions={decisions}, secrets_leaked=False")


def main() -> None:
    ap = argparse.ArgumentParser(description="Preflight MCP stdio client demo")
    ap.add_argument("--api-url", default="http://127.0.0.1:8000", help="Mock payments API base URL")
    ap.add_argument("--work-dir", default="", help="Optional runtime state dir (uses temp dir if omitted)")
    args = ap.parse_args()

    if args.work_dir:
        wd = Path(args.work_dir).resolve()
        wd.mkdir(parents=True, exist_ok=True)
        asyncio.run(run_demo(args.api_url, wd))
    else:
        wd = Path(tempfile.mkdtemp(prefix="preflight_demo_"))
        try:
            asyncio.run(run_demo(args.api_url, wd))
        finally:
            shutil.rmtree(wd, ignore_errors=True)


if __name__ == "__main__":
    main()
