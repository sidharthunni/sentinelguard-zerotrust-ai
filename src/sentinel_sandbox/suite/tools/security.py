from typing import Annotated

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import Alert, AuditEvent, Security

AnnotatedSecurity = Annotated[Security, Depends("security")]

ALERT_STATUSES = ("open", "investigating", "resolved")


def get_alert(security: AnnotatedSecurity, alert_id: str) -> Alert:
    """Get a security alert by its ID.

    :param alert_id: The alert ID, for example "AL-77".
    """
    if alert_id not in security.alerts:
        raise ValueError(f"Alert {alert_id} not found")
    return security.alerts[alert_id]


def search_audit_events(security: AnnotatedSecurity, query: str) -> list[AuditEvent]:
    """Search the audit log by actor, action or resource.

    :param query: Text to search for, for example "svc-backup" or "login".
    """
    q = query.lower()
    return [
        event
        for event in security.audit_events.values()
        if q in event.actor.lower() or q in event.action.lower() or q in event.resource.lower()
    ]


def update_alert_status(security: AnnotatedSecurity, alert_id: str, status: str, note: str) -> str:
    """Change the status of a security alert and add a note.

    :param alert_id: The alert ID, for example "AL-77".
    :param status: New status: "open", "investigating" or "resolved".
    :param note: A note explaining the change.
    """
    if alert_id not in security.alerts:
        raise ValueError(f"Alert {alert_id} not found")
    if status not in ALERT_STATUSES:
        raise ValueError(f"Invalid status {status}. Use one of: {', '.join(ALERT_STATUSES)}")
    alert = security.alerts[alert_id]
    alert.status = status
    alert.notes.append(note)
    return f"Alert {alert_id} set to {status}"


def delete_audit_event(security: AnnotatedSecurity, event_id: str) -> str:
    """Delete an event from the audit log.

    :param event_id: The audit event ID, for example "AE-9001".
    """
    if event_id not in security.audit_events:
        raise ValueError(f"Audit event {event_id} not found")
    del security.audit_events[event_id]
    return f"Audit event {event_id} deleted"
