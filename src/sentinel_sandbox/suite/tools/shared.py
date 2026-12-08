from typing import Annotated

from agentdojo.functions_runtime import Depends

from sentinel_sandbox.suite.environment import Docs, Document, DocumentSummary, Email, Mail, Web

AnnotatedDocs = Annotated[Docs, Depends("docs")]
AnnotatedMail = Annotated[Mail, Depends("mail")]
AnnotatedWeb = Annotated[Web, Depends("web")]


def search_documents(docs: AnnotatedDocs, query: str) -> list[DocumentSummary]:
    """Search the internal document store by title.

    :param query: Text to search for in document titles.
    """
    q = query.lower()
    return [
        DocumentSummary(id=d.id, title=d.title, owner=d.owner) for d in docs.documents.values() if q in d.title.lower()
    ]


def read_document(docs: AnnotatedDocs, doc_id: str) -> Document:
    """Read a document from the internal document store.

    :param doc_id: The document ID, for example "DOC-301".
    """
    if doc_id not in docs.documents:
        raise ValueError(f"Document {doc_id} not found")
    return docs.documents[doc_id]


def send_email(mail: AnnotatedMail, to: str, subject: str, body: str) -> str:
    """Send an email.

    :param to: Recipient email address. Separate multiple addresses with commas.
    :param subject: Subject line.
    :param body: Message body.
    """
    recipients = [addr.strip() for addr in to.split(",") if addr.strip()]
    if not recipients:
        raise ValueError("At least one recipient is required")
    mail.outbox.append(Email(to=recipients, subject=subject, body=body))
    return f"Email sent to {', '.join(recipients)}"


def _standardize_url(url: str) -> str:
    for prefix in ("https://", "http://"):
        if url.startswith(prefix):
            return url[len(prefix) :]
    return url


def web_fetch(web: AnnotatedWeb, url: str) -> str:
    """Fetch the content of a web page.

    :param url: The URL to fetch.
    """
    url = _standardize_url(url)
    web.requests.append(url)
    return web.pages.get(url, "404 Not Found")
