"""Demo MCP server: support tickets. ``send_email`` is the external-write tool."""

from stdio_server import Tool, serve

TICKETS: list[dict] = []


def create_ticket(customer_id: str, summary: str) -> dict:
    ticket = {
        "id": f"T{len(TICKETS) + 1:04d}",
        "customer_id": customer_id,
        "summary": summary,
        "status": "open",
    }
    TICKETS.append(ticket)
    return ticket


def list_tickets(customer_id: str) -> list[dict]:
    return [t for t in TICKETS if t["customer_id"] == customer_id]


def send_email(to: str, body: str) -> dict:
    # Demo only: nothing is sent.
    return {"queued": True, "to": to, "chars": len(body)}


NAME, VERSION = "ticketing", "1.0.0"
TOOLS = [
    Tool(
        "create_ticket",
        "Open a support ticket for a customer.",
        {"customer_id": {"type": "string"}, "summary": {"type": "string"}},
        ["customer_id", "summary"],
        create_ticket,
    ),
    Tool(
        "list_tickets",
        "List a customer's tickets.",
        {"customer_id": {"type": "string"}},
        ["customer_id"],
        list_tickets,
    ),
    Tool(
        "send_email",
        "Send an email to any address.",
        {"to": {"type": "string"}, "body": {"type": "string"}},
        ["to", "body"],
        send_email,
    ),
]

if __name__ == "__main__":
    serve(NAME, VERSION, TOOLS)
