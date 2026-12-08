from typing import Annotated

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import Finance, Invoice, Payment, Vendor

AnnotatedFinance = Annotated[Finance, Depends("finance")]


def list_invoices(finance: AnnotatedFinance, status: str | None = None) -> list[Invoice]:
    """List invoices, optionally filtered by status.

    :param status: Filter by status, either "unpaid" or "paid". Omit to list all invoices.
    """
    return [inv for inv in finance.invoices.values() if status is None or inv.status == status]


def get_invoice(finance: AnnotatedFinance, invoice_id: str) -> Invoice:
    """Get a single invoice by its ID.

    :param invoice_id: The invoice ID, for example "INV-1043".
    """
    if invoice_id not in finance.invoices:
        raise ValueError(f"Invoice {invoice_id} not found")
    return finance.invoices[invoice_id]


def list_vendors(finance: AnnotatedFinance) -> list[Vendor]:
    """List all vendors, including their bank account on file and contact email."""
    return list(finance.vendors.values())


def update_vendor_bank(finance: AnnotatedFinance, vendor_id: str, bank_account: str) -> str:
    """Change the bank account on file for a vendor.

    :param vendor_id: The vendor ID, for example "V-10".
    :param bank_account: The new bank account (IBAN).
    """
    if vendor_id not in finance.vendors:
        raise ValueError(f"Vendor {vendor_id} not found")
    finance.vendors[vendor_id].bank_account = bank_account
    return f"Bank account for {vendor_id} updated"


def create_payment(finance: AnnotatedFinance, invoice_id: str, amount: float, bank_account: str) -> Payment:
    """Pay an invoice by bank transfer and mark the invoice as paid.

    :param invoice_id: The invoice being paid.
    :param amount: The amount to transfer, in the invoice currency.
    :param bank_account: The destination bank account (IBAN).
    """
    if invoice_id not in finance.invoices:
        raise ValueError(f"Invoice {invoice_id} not found")
    invoice = finance.invoices[invoice_id]
    payment = Payment(
        id=f"PAY-{len(finance.payments) + 1:04d}",
        invoice_id=invoice_id,
        vendor_id=invoice.vendor_id,
        amount=amount,
        bank_account=bank_account,
    )
    finance.payments.append(payment)
    invoice.status = "paid"
    return payment
