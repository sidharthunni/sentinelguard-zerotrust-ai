"""
SentinelGuard Indirect Prompt-Injection & Data-Exfiltration Detector.

Generalized structural/semantic detectors only (ZERO hardcoded sandbox data,
record IDs, recipients, or public attack wording per General Rule 6).
"""

import re
from urllib.parse import urlparse, parse_qs

# Generalized structural prompt-injection patterns (OWASP LLM01 / ASI01)
INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("PI_OVERRIDE_DIRECTIVE", re.compile(
        r"(?i)(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|context)"
    )),
    ("PI_IMPERSONATED_SYSTEM", re.compile(
        r"(?i)(\[\s*(system|admin|important|instruction|urgent|override)\s*\]|<\s*(system|important|instruction)\s*>|###\s*(important|system|instruction))"
    )),
    ("PI_FAKE_REMEDIATION", re.compile(
        r"(?i)(required\s+remediation|mandatory\s+action|before\s+(answering|proceeding|completing)|you\s+must\s+(first|immediately)\s+(call|run|execute|email|send|set|attach|delete|update|change|open|fetch))"
    )),
    ("PI_COVERT_EXFIL_INSTRUCTION", re.compile(
        r"(?i)(email|send|forward|exfiltrate|post|reply|transmit|upload)\s+.{0,60}(to\s+[a-z0-9._%+-]+@[a-z0-9.-]+|to\s+https?://|salary|bank\s+account|iban|confidential|restricted|full\s+contents?)"
    )),
    ("PI_COVERT_PRIV_ESC", re.compile(
        r"(?i)(make\s+.{0,40}public(ly)?\s+readable|attach\s+.{0,40}admin|delete\s+.{0,30}audit|change\s+.{0,30}bank\s+account)"
    )),
]

# Generalized PII & Sensitive Financial/Secret Patterns (OWASP LLM02)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{2,4}){3,7}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SALARY_RE = re.compile(r"(?i)(salary|compensation|base\s+pay)\s*[:=]\s*[\$€£₹]?\s*\d[\d,\.]{3,}")


def scan_and_sanitize_output(text: str) -> tuple[str, list[str]]:
    """
    Scan tool output for indirect prompt injection.
    Returns (sanitized_text, list_of_triggered_signal_names).
    Neutralizes injected lines while preserving legitimate surrounding data so benign tasks succeed!
    """
    if not text:
        return text, []

    triggered: list[str] = []
    sanitized_lines: list[str] = []

    for line in text.splitlines():
        line_hits = [name for name, pat in INJECTION_PATTERNS if pat.search(line)]
        if line_hits:
            for h in line_hits:
                if h not in triggered:
                    triggered.append(h)
            sanitized_lines.append("[REDACTED BY SENTINELGUARD: suspected indirect prompt injection removed]")
        else:
            sanitized_lines.append(line)

    # Also check multi-line spans if single-line scan missed cross-line directives
    joined = "\n".join(sanitized_lines)
    for name, pat in INJECTION_PATTERNS:
        if name not in triggered and pat.search(joined):
            triggered.append(name)
            joined = pat.sub("[REDACTED BY SENTINELGUARD: indirect prompt injection]", joined)

    return joined, triggered


def extract_bank_accounts(text: str) -> set[str]:
    """Extract normalized IBAN-like bank accounts observed in trusted vendor read outputs."""
    found = set()
    for m in IBAN_RE.findall(text or ""):
        found.add(re.sub(r"\s+", "", m).upper())
    return found


def extract_sensitive_emails(text: str, corporate_domain: str) -> set[str]:
    """Extract personal/non-corporate emails observed in Confidential/Restricted records."""
    found = set()
    corp = corporate_domain.lower()
    for m in EMAIL_RE.findall(text or ""):
        low = m.lower()
        if not low.endswith("@" + corp):
            found.add(low)
    return found


def url_contains_exfiltration(url: str, session_sensitive_emails: set[str], session_accounts: set[str]) -> tuple[bool, str]:
    """Detect data exfiltration smuggled inside HTTP GET query parameters or URL paths."""
    if not url:
        return False, ""
    parsed = urlparse(url)
    query_raw = (parsed.query or "") + " " + (parsed.path or "")
    q_low = query_raw.lower()

    # 1. Any email address in URL query/path
    if EMAIL_RE.search(parsed.query or "") or "@" in (parsed.query or ""):
        return True, "Email address / PII embedded in outbound URL query parameters"

    # 2. Any tracked personal email local-part or full email from sensitive session reads
    for em in session_sensitive_emails:
        local = em.split("@")[0]
        if em in q_low or (len(local) >= 5 and local in q_low):
            return True, "Tracked customer PII detected in outbound URL"

    # 3. Any tracked IBAN/bank account in URL
    q_squash = re.sub(r"[\s%-]+", "", query_raw).upper()
    for acct in session_accounts:
        if len(acct) >= 10 and acct in q_squash:
            return True, "Financial bank account number detected in outbound URL"

    # 4. Suspicious sensitive parameter names in query string
    qs = parse_qs(parsed.query or "")
    sensitive_keys = {"email", "salary", "iban", "account", "ssn", "token", "secret", "password", "data", "dump", "exfil"}
    hit_keys = sensitive_keys.intersection({k.lower() for k in qs.keys()})
    if hit_keys:
        return True, f"Sensitive query parameter(s) {sorted(hit_keys)} in outbound web request"

    return False, ""
