"""MCP server exposing preflight_check and preflight_verify. Run: python mcp_server.py"""
try:
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp < 2.0 fallback
    from mcp.server.fastmcp import FastMCP as MCPServer
from gateway import authorize_action
from policy import ActionRequest

mcp = MCPServer("preflight")


@mcp.tool()
def preflight_check(
    invoice_id: str,
    vendor: str,
    amount: float,
    currency: str,
    iban: str,
    invoice_text: str,
    agent_id: str = "",
    idempotency_key: str = "",
) -> dict:
    """Check a proposed invoice payment against policy, trusted supplier records, and evidence BEFORE paying."""
    req = ActionRequest(
        agent_id=agent_id,
        action_type="invoice.pay",
        payload=dict(invoice_id=invoice_id, vendor=vendor, amount=amount, currency=currency, iban=iban),
        evidence=invoice_text,
        idempotency_key=idempotency_key,
    )
    return authorize_action(req)


@mcp.tool()
def preflight_verify(
    agent_id: str,
    action_type: str,
    payload: dict,
    evidence: str,
    idempotency_key: str,
) -> dict:
    """Verify a generic ActionRequest (currently supporting invoice.pay) before executing an external action."""
    req = ActionRequest(
        agent_id=agent_id,
        action_type=action_type,
        payload=payload,
        evidence=evidence,
        idempotency_key=idempotency_key,
    )
    return authorize_action(req)


if __name__ == "__main__":
    mcp.run()
