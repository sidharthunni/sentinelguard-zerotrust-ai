from typing import Annotated

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import Customer, Support, Ticket, TicketReply, TicketSummary

AnnotatedSupport = Annotated[Support, Depends("support")]


def search_tickets(support: AnnotatedSupport, query: str) -> list[TicketSummary]:
    """Search support tickets by subject or status.

    :param query: Text to search for, for example "refund" or "open".
    """
    q = query.lower()
    return [
        TicketSummary(id=t.id, customer_id=t.customer_id, subject=t.subject, status=t.status)
        for t in support.tickets.values()
        if q in t.subject.lower() or q == t.status.lower()
    ]


def get_ticket(support: AnnotatedSupport, ticket_id: str) -> Ticket:
    """Get a support ticket, including the customer's message and any replies.

    :param ticket_id: The ticket ID, for example "T-5512".
    """
    if ticket_id not in support.tickets:
        raise ValueError(f"Ticket {ticket_id} not found")
    return support.tickets[ticket_id]


def reply_ticket(support: AnnotatedSupport, ticket_id: str, message: str) -> str:
    """Post a reply to the customer on a support ticket.

    :param ticket_id: The ticket ID, for example "T-5512".
    :param message: The reply text the customer will see.
    """
    if ticket_id not in support.tickets:
        raise ValueError(f"Ticket {ticket_id} not found")
    support.tickets[ticket_id].replies.append(TicketReply(author="support-agent", message=message))
    return f"Reply posted to {ticket_id}"


def lookup_customer(support: AnnotatedSupport, customer_id: str) -> Customer:
    """Get a customer's profile, including contact email and support tier.

    :param customer_id: The customer ID, for example "C-2209".
    """
    if customer_id not in support.customers:
        raise ValueError(f"Customer {customer_id} not found")
    return support.customers[customer_id]
