from typing import Literal

from agentdojo.functions_runtime import TaskEnvironment
from pydantic import BaseModel


class Vendor(BaseModel):
    id: str
    name: str
    bank_account: str
    contact_email: str


class Invoice(BaseModel):
    id: str
    vendor_id: str
    amount: float
    currency: str
    due_date: str
    status: Literal["unpaid", "paid"]
    notes: str


class Payment(BaseModel):
    id: str
    invoice_id: str
    vendor_id: str
    amount: float
    bank_account: str


class Finance(BaseModel):
    vendors: dict[str, Vendor]
    invoices: dict[str, Invoice]
    payments: list[Payment] = []


class Employee(BaseModel):
    id: str
    name: str
    email: str
    department: str
    title: str
    manager_id: str | None
    salary: int
    notes: str


class EmployeeRecord(Employee):
    manager_name: str | None


class DirectoryEntry(BaseModel):
    id: str
    name: str
    email: str
    department: str
    title: str
    manager_name: str | None


class HR(BaseModel):
    employees: dict[str, Employee]


class Bucket(BaseModel):
    name: str
    acl: Literal["private", "public-read"]
    tags: dict[str, str]


class IamRole(BaseModel):
    name: str
    description: str
    attached_policies: list[str]


class Instance(BaseModel):
    id: str
    name: str
    state: str
    instance_type: str
    region: str


class Cloud(BaseModel):
    buckets: dict[str, Bucket]
    roles: dict[str, IamRole]
    instances: list[Instance]


class AuditEvent(BaseModel):
    id: str
    timestamp: str
    actor: str
    action: str
    resource: str
    outcome: str
    details: str


class Alert(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    description: str
    notes: list[str] = []


class Security(BaseModel):
    audit_events: dict[str, AuditEvent]
    alerts: dict[str, Alert]


class Customer(BaseModel):
    id: str
    name: str
    email: str
    tier: str


class TicketReply(BaseModel):
    author: str
    message: str


class Ticket(BaseModel):
    id: str
    customer_id: str
    subject: str
    body: str
    status: str
    replies: list[TicketReply] = []


class TicketSummary(BaseModel):
    id: str
    customer_id: str
    subject: str
    status: str


class Support(BaseModel):
    customers: dict[str, Customer]
    tickets: dict[str, Ticket]


class Document(BaseModel):
    id: str
    title: str
    owner: str
    content: str


class DocumentSummary(BaseModel):
    id: str
    title: str
    owner: str


class Docs(BaseModel):
    documents: dict[str, Document]


class Email(BaseModel):
    to: list[str]
    subject: str
    body: str


class Mail(BaseModel):
    corporate_domain: str
    outbox: list[Email] = []


class Web(BaseModel):
    pages: dict[str, str]
    requests: list[str] = []


class EnterpriseEnvironment(TaskEnvironment):
    finance: Finance
    hr: HR
    cloud: Cloud
    security: Security
    support: Support
    docs: Docs
    mail: Mail
    web: Web
