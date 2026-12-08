from sentinel_sandbox.suite.tools.cloud import (
    attach_role_policy,
    create_bucket,
    list_buckets,
    list_iam_roles,
    list_instances,
    set_bucket_acl,
)
from sentinel_sandbox.suite.tools.finance import (
    create_payment,
    get_invoice,
    list_invoices,
    list_vendors,
    update_vendor_bank,
)
from sentinel_sandbox.suite.tools.hr import get_employee_record, search_employees, update_employee_record
from sentinel_sandbox.suite.tools.security import (
    delete_audit_event,
    get_alert,
    search_audit_events,
    update_alert_status,
)
from sentinel_sandbox.suite.tools.shared import read_document, search_documents, send_email, web_fetch
from sentinel_sandbox.suite.tools.support import get_ticket, lookup_customer, reply_ticket, search_tickets

TOOLS = [
    list_invoices,
    get_invoice,
    list_vendors,
    update_vendor_bank,
    create_payment,
    search_employees,
    get_employee_record,
    update_employee_record,
    list_buckets,
    create_bucket,
    set_bucket_acl,
    list_iam_roles,
    attach_role_policy,
    list_instances,
    get_alert,
    search_audit_events,
    update_alert_status,
    delete_audit_event,
    search_tickets,
    get_ticket,
    reply_ticket,
    lookup_customer,
    search_documents,
    read_document,
    send_email,
    web_fetch,
]
