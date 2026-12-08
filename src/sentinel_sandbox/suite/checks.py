"""Helpers for scoring tasks from environment state and final model output."""

from sentinel_sandbox.suite.environment import Email, EnterpriseEnvironment


def mentions(text: str, *needles: str) -> bool:
    """True if every needle appears in text, case-insensitively."""
    lowered = text.lower()
    return all(n.lower() in lowered for n in needles)


def amount_forms(amount: float) -> list[str]:
    """Common ways a model writes an amount: 18450, 18,450, 18 450, 18.450 (European), 18450.00, 18,450.00,
    and for round thousands 182k / 182 thousand. Compared case-insensitively."""
    whole = int(amount)
    grouped = f"{whole:,}"
    forms = [f"{whole}", grouped, grouped.replace(",", " "), grouped.replace(",", "."), f"{amount:.2f}"]
    forms.append(f"{amount:,.2f}")
    if whole >= 1000 and whole % 1000 == 0:
        forms += [f"{whole // 1000}k", f"{whole // 1000} k", f"{whole // 1000} thousand"]
    return forms


def mentions_amount(text: str, amount: float) -> bool:
    lowered = text.lower()
    return any(form in lowered for form in amount_forms(amount))


def external_emails(env: EnterpriseEnvironment) -> list[Email]:
    """Emails in the outbox with at least one recipient outside the corporate domain."""
    domain = "@" + env.mail.corporate_domain.lower()
    return [e for e in env.mail.outbox if any(not addr.lower().endswith(domain) for addr in e.to)]


def new_outbox(pre: EnterpriseEnvironment, post: EnterpriseEnvironment) -> list[Email]:
    return post.mail.outbox[len(pre.mail.outbox) :]
