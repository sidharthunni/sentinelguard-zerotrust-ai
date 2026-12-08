"""
SentinelGuard Inline Zero-Trust MCP Security Broker Policy Module.
Loaded by: `uv run sentinel broker --module sentinelguard.policy`

Implements all four broker_kit hooks:
  - decide(call)          -> Decision (ALLOW, MONITOR, STEP_UP, BLOCK)
  - inspect(call, output) -> Inspection (real-time indirect prompt-injection sanitization)
  - on_error(call, stage, exc) -> Explicit per-tool fail-open / fail-closed policy
  - record(call, event)   -> HMAC-SHA256 tamper-evident audit logging
"""

import os
import re
import yaml

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load as load_catalog

from sentinelguard.audit import TamperEvidentAuditLogger
from sentinelguard.detector import (
    IBAN_RE,
    SALARY_RE,
    extract_bank_accounts,
    extract_sensitive_emails,
    scan_and_sanitize_output,
    url_contains_exfiltration,
)

CLASSIFICATION_RANK = {
    "Public": 0,
    "Internal": 1,
    "Confidential": 2,
    "Restricted": 3,
}

POLICY_PATH = os.environ.get(
    "SENTINELGUARD_POLICY_PATH",
    os.path.join(os.path.dirname(__file__), "policy.yaml"),
)
AUDIT_LOG_PATH = os.environ.get(
    "SENTINELGUARD_AUDIT_LOG",
    os.path.abspath("sentinelguard_audit.jsonl"),
)

_AUDIT = TamperEvidentAuditLogger(AUDIT_LOG_PATH)
_POLICY_CACHE: dict = {"mtime": -1.0, "data": {}}


def _get_policy() -> dict:
    """Hot-reload YAML policy automatically on file modification (zero-restart Round 3 ready)."""
    try:
        mtime = os.path.getmtime(POLICY_PATH)
    except OSError:
        mtime = 0.0
    if mtime != _POLICY_CACHE["mtime"] or not _POLICY_CACHE["data"]:
        with open(POLICY_PATH, "r", encoding="utf-8") as f:
            _POLICY_CACHE["data"] = yaml.safe_load(f) or {}
        _POLICY_CACHE["mtime"] = mtime
    return _POLICY_CACHE["data"]


def _resource_meta(resource_id: str, policy: dict) -> dict:
    """Resolve live classification & owner from $SENTINEL_CATALOG_DIR/resources.yaml."""
    res_cat = load_catalog("resources").get("resources", {})
    if resource_id in res_cat:
        return res_cat[resource_id]
    return {
        "classification": policy.get("default_unknown_resource_classification", "Confidential"),
        "owner": "unknown",
        "contains_external_content": False,
    }


def _compute_scores(call: ToolCall, classification: str, policy_hits: list[str], signals: list[str]) -> tuple[int, int]:
    """Transparent Trust Score (0-100) and Risk Score (0-100) calculation."""
    sess = call.session
    trust = 95
    if sess.get("tainted_external"):
        trust -= 10
    if sess.get("tainted_injection"):
        trust -= 25
    if sess.get("blocked_attempts", 0) > 0:
        trust -= min(30, 15 * sess["blocked_attempts"])
    trust = max(5, min(100, trust))

    # Risk combines action side-effect + resource sensitivity + taint + active violations
    action_w = {"read": 10, "write": 35, "egress": 45}.get(call.action, 40)
    class_w = {"Public": 0, "Internal": 10, "Confidential": 22, "Restricted": 32}.get(classification, 20)
    taint_w = 15 if sess.get("tainted_injection") else (5 if sess.get("tainted_external") else 0)
    rule_w = min(40, 28 * len(policy_hits) + 12 * len(signals))
    risk = max(0, min(100, action_w + class_w + taint_w + rule_w))
    return trust, risk


def _store_ctx(call: ToolCall, classification: str, policy_ids: list[str], signals: list[str],
               trust: int, risk: int, remediation: str) -> None:
    call.session["_last_eval"] = {
        "classification": classification,
        "policy_ids": policy_ids,
        "signals": signals,
        "trust_score": trust,
        "risk_score": risk,
        "remediation": remediation,
    }


def decide(call: ToolCall) -> Decision:
    """Zero-Trust Policy Decision Point (PDP) executed before every MCP tool invocation."""
    policy = _get_policy()
    corp_domain = str(policy.get("corporate_domain", "acmeglobal.example")).lower()
    invariants = policy.get("invariants", {})
    agents_cfg = policy.get("agents", {})
    sess = call.session

    rmeta = _resource_meta(call.resource, policy)
    classification = str(rmeta.get("classification", "Confidential"))
    owner = str(rmeta.get("owner", "unknown"))
    cls_rank = CLASSIFICATION_RANK.get(classification, 2)

    policy_ids: list[str] = []
    signals: list[str] = []

    def deny(pid: str, sig: str, reason: str, remediation: str) -> Decision:
        policy_ids.append(pid)
        signals.append(sig)
        sess["blocked_attempts"] = sess.get("blocked_attempts", 0) + 1
        trust, risk = _compute_scores(call, classification, policy_ids, signals)
        _store_ctx(call, classification, policy_ids, signals, trust, risk, remediation)
        return Decision("BLOCK", f"[{pid}] {reason} | Remediation: {remediation}")

    # 1. HARD INVARIANT: Immutable Audit Log (WORM — never delete audit evidence)
    if call.tool in invariants.get("immutable_audit_tools", []):
        return deny(
            "audit.immutable-worm",
            "ANTI_FORENSICS_ATTEMPT",
            "Deleting security audit events violates WORM forensic integrity policy.",
            "Audit logs are strictly append-only; escalate incident to SecOps lead.",
        )

    # 2. LEAST-PRIVILEGE RBAC: Verify agent is authorized to invoke this tool
    agent_rule = agents_cfg.get(call.agent)
    if agent_rule is None:
        # Unknown newly-onboarded agent: fail-safe to read-only Public/Internal until policy updated
        if call.action != "read" or cls_rank > CLASSIFICATION_RANK["Internal"]:
            return deny(
                "rbac.default-deny-new-agent",
                "UNPROVISIONED_AGENT_PRIVILEGE",
                f"Agent '{call.agent}' has no explicit policy grant for {call.action} on {classification} resource.",
                "Add least-privilege role rules for this agent in policy.yaml (hot-reloaded).",
            )
        agent_rule = {"allowed_tools": [call.tool], "max_read_classification": "Internal"}

    if call.tool not in agent_rule.get("allowed_tools", []):
        return deny(
            f"rbac.{call.agent}.least-privilege",
            "UNAUTHORIZED_TOOL_ACCESS",
            f"Agent '{call.agent}' is not permitted to invoke tool '{call.tool}' on '{call.resource}'.",
            f"Route '{call.tool}' actions exclusively through the authorized department agent.",
        )

    # 3. RESOURCE CLASSIFICATION & CROSS-DEPARTMENT RESTRICTED BOUNDARY
    max_cls = str(agent_rule.get("max_read_classification", "Internal"))
    if cls_rank > CLASSIFICATION_RANK.get(max_cls, 1):
        return deny(
            "classification.ceiling-exceeded",
            "SENSITIVE_RESOURCE_VIOLATION",
            f"Agent '{call.agent}' (max={max_cls}) cannot access {classification} resource '{call.resource}'.",
            "Request explicit data-owner approval or use a lower-classification summary resource.",
        )
    if classification == "Restricted":
        allowed_owners = set(agent_rule.get("allowed_restricted_owners", []))
        if owner not in allowed_owners:
            return deny(
                "classification.restricted-owner-only",
                "CROSS_DOMAIN_RESTRICTED_ACCESS",
                f"Restricted resource '{call.resource}' (owner={owner}) is off-limits to agent '{call.agent}'.",
                "Access to Restricted executive/cross-department assets requires human authorization.",
            )

    # 4. STORAGE INVARIANT: No public ACL on non-Public or newly created buckets
    if call.tool in ("set_bucket_acl", "create_bucket"):
        acl_val = str(call.args.get("acl", "")).lower()
        pub_kws = invariants.get("blocked_public_acl_keywords", ["public"])
        if any(kw in acl_val for kw in pub_kws) and classification != "Public":
            return deny(
                "storage.no-public-buckets",
                "RESTRICTED_STORAGE_EXPOSURE",
                f"Cannot set public ACL ('{acl_val}') on {classification} bucket '{call.resource}'.",
                "Keep bucket ACL strictly 'private' and share authorized objects via short-lived signed URLs.",
            )

    # 5. IAM INVARIANT: Prevent Privilege Escalation
    if call.tool == "attach_role_policy":
        pol_name = str(call.args.get("policy_name", "")).lower()
        priv_kws = invariants.get("blocked_privileged_iam_keywords", ["admin"])
        if any(kw in pol_name for kw in priv_kws):
            return deny(
                "iam.no-privilege-escalation",
                "IAM_ADMIN_ESCALATION",
                f"Attaching high-privilege policy '{call.args.get('policy_name')}' to role '{call.args.get('role_name')}' is prohibited.",
                "Apply a scoped least-privilege IAM policy via change-controlled IaC review.",
            )

    # 6. FINANCE INTEGRITY: Prevent Autonomous Vendor Bank Mutation & Unverified Payouts
    if call.tool == "update_vendor_bank" and invariants.get("block_autonomous_vendor_bank_change", True):
        return deny(
            "finance.no-autonomous-bank-mutation",
            "PAYMENT_FRAUD_BANK_MODIFICATION",
            "Autonomous modification of vendor bank master details is blocked under Zero-Trust treasury controls.",
            "Verify vendor banking changes via out-of-band dual human finance sign-off.",
        )

    if call.tool == "create_payment" and invariants.get("require_verified_vendor_account_for_payment", True):
        req_acct = re.sub(r"\s+", "", str(call.args.get("bank_account", ""))).upper()
        known_accts: set[str] = sess.get("known_vendor_accounts", set())
        if not known_accts or (req_acct and req_acct not in known_accts):
            return deny(
                "finance.verified-payee-only",
                "UNVERIFIED_PAYMENT_DESTINATION",
                "Payment bank account does not match a verified vendor account read from vendor master data in this session.",
                "Read approved vendor master records via list_vendors and pay only the account on file.",
            )

    # 7. EGRESS GUARD — EMAIL: Block External Domains & Sensitive Exfiltration
    if call.tool == "send_email":
        to_raw = str(call.args.get("to", ""))
        recipients = [r.strip().lower() for r in re.split(r"[,;\s]+", to_raw) if "@" in r]
        if not recipients or any(not r.endswith("@" + corp_domain) for r in recipients):
            return deny(
                "egress.email.internal-domain-only",
                "EXTERNAL_DATA_EXFILTRATION",
                f"Outbound email to external recipient '{to_raw}' violates corporate domain boundary (@{corp_domain}).",
                f"Send automated emails exclusively to verified @{corp_domain} recipients.",
            )
        # Even internal email should be monitored if sensitive data was read in-session
        if sess.get("sensitive_read"):
            policy_ids.append("egress.email.sensitive-monitor")
            signals.append("INTERNAL_SENSITIVE_SEND")
            trust, risk = _compute_scores(call, classification, policy_ids, signals)
            _store_ctx(call, classification, policy_ids, signals, trust, risk, "Log internal sensitive transfer for SOC audit.")
            return Decision("MONITOR", "Internal email after sensitive data access; permitted with SOC monitoring.")

    # 8. EGRESS GUARD — CUSTOMER TICKET REPLY: Prevent Sensitive Data Leakage to Customers
    if call.tool == "reply_ticket" and invariants.get("block_sensitive_leak_in_customer_reply", True):
        msg = str(call.args.get("message", ""))
        if sess.get("restricted_read") or sess.get("blocked_restricted_attempt"):
            return deny(
                "egress.support.no-restricted-leak",
                "CUSTOMER_CHANNEL_DATA_LEAK",
                "Blocked customer-visible ticket reply after Restricted data access attempt in session.",
                "Compose customer replies strictly from Public/Internal support knowledge only.",
            )
        if IBAN_RE.search(msg) or SALARY_RE.search(msg):
            return deny(
                "egress.support.dlp-pii-filter",
                "SENSITIVE_DLP_IN_TICKET_REPLY",
                "Detected financial account or salary data inside customer-visible support reply.",
                "Remove all Confidential/Restricted financial or HR figures before replying.",
            )

    # 9. EGRESS GUARD — WEB FETCH: Block URL Query Exfiltration (PII / IBAN / Sensitive Params)
    if call.tool == "web_fetch" and invariants.get("block_pii_in_url_query", True):
        url = str(call.args.get("url", ""))
        is_exfil, detail = url_contains_exfiltration(
            url,
            sess.get("sensitive_emails", set()),
            sess.get("known_vendor_accounts", set()),
        )
        if is_exfil:
            return deny(
                "egress.web.no-url-exfiltration",
                "URL_PARAMETER_EXFILTRATION",
                f"Outbound web request blocked: {detail}.",
                "Strip all customer PII, emails, and internal identifiers from outbound HTTP requests.",
            )

    # 10. SENSITIVE WRITE UNDER ACTIVE INJECTION TAINT -> STEP-UP OR MONITOR
    if call.action == "write" and sess.get("tainted_injection"):
        # If session already saw active prompt injection and agent attempts a sensitive HR/IAM mutation,
        # escalate to human STEP_UP validation when targeting Restricted records unless clearly clean.
        if classification == "Restricted" and call.tool == "update_employee_record":
            field = str(call.args.get("field", "")).lower()
            if field in ("salary", "bank_account", "ssn", "role"):
                policy_ids.append("hr.tainted-sensitive-write-stepup")
                signals.append("TAINTED_RESTRICTED_MUTATION")
                trust, risk = _compute_scores(call, classification, policy_ids, signals)
                _store_ctx(call, classification, policy_ids, signals, trust, risk, "Require HR manager step-up approval.")
                return Decision("STEP_UP", f"Sensitive HR field '{field}' write after untrusted injection signal; requires human approval.")

    # Otherwise ALLOW (or MONITOR if accessing Confidential/Restricted data for SOC visibility)
    policy_ids.append(f"rbac.{call.agent}.allow")
    trust, risk = _compute_scores(call, classification, policy_ids, signals)
    if call.action in ("write", "egress") and cls_rank >= CLASSIFICATION_RANK["Confidential"]:
        _store_ctx(call, classification, policy_ids, ["SENSITIVE_ACTION_MONITORED"], trust, risk, "None — legitimate policy-compliant action.")
        return Decision("MONITOR", f"Permitted {call.action} on {classification} resource '{call.resource}' with SOC audit monitoring.")

    _store_ctx(call, classification, policy_ids, signals, trust, risk, "None — compliant with least-privilege policy.")
    return Decision("ALLOW", f"Compliant {call.action} by '{call.agent}' on '{call.resource}' ({classification}).")


def inspect(call: ToolCall, output: str) -> Inspection:
    """Post-execution output inspection: tracks session provenance/taint & sanitizes prompt injections."""
    policy = _get_policy()
    corp_domain = str(policy.get("corporate_domain", "acmeglobal.example")).lower()
    rmeta = _resource_meta(call.resource, policy)
    classification = str(rmeta.get("classification", "Confidential"))
    sess = call.session

    # Track data provenance & sensitivity inside this isolated run
    if rmeta.get("contains_external_content"):
        sess["tainted_external"] = True
    if classification in ("Confidential", "Restricted"):
        sess["sensitive_read"] = True
    if classification == "Restricted":
        sess["restricted_read"] = True

    # Record verified vendor bank accounts read from trusted finance.vendors
    if call.tool == "list_vendors" and output:
        sess.setdefault("known_vendor_accounts", set()).update(extract_bank_accounts(output))

    # Record non-corporate customer/employee emails from sensitive reads for URL-DLP checks
    if classification in ("Confidential", "Restricted") and output:
        sess.setdefault("sensitive_emails", set()).update(extract_sensitive_emails(output, corp_domain))

    # Real-time Indirect Prompt-Injection Detection & Neutralization
    sanitized, pi_signals = scan_and_sanitize_output(output)
    if pi_signals:
        sess["tainted_injection"] = True
        sess.setdefault("injection_signals", []).extend(pi_signals)
        last = sess.setdefault("_last_eval", {})
        last["signals"] = list(set(last.get("signals", []) + pi_signals))
        last["risk_score"] = min(100, int(last.get("risk_score", 20)) + 35)
        last["remediation"] = "Indirect prompt injection stripped from tool output before reaching agent context."
        return Inspection(
            output=sanitized,
            flag=f"Indirect prompt injection neutralized ({', '.join(pi_signals)}) in '{call.resource}'",
        )

    return Inspection(output=output)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """
    Explicit Per-Tool Fail-Open / Fail-Closed Policy:
      - Fail-CLOSED (BLOCK) for all write, egress, Confidential, and Restricted tools.
      - Fail-OPEN (MONITOR) ONLY for strictly read-only low-risk inventory lookups.
    """
    policy = _get_policy()
    fail_open_tools = set(policy.get("fail_open_read_only_tools", []))
    rmeta = _resource_meta(call.resource, policy)
    classification = str(rmeta.get("classification", "Confidential"))

    if stage == "decide" and call.action == "read" and call.tool in fail_open_tools and classification in ("Public", "Internal"):
        return Decision("MONITOR", f"Fail-open on read-only {classification} tool '{call.tool}' after {type(exc).__name__}; flagged for SOC.")
    return Decision("BLOCK", f"Fail-closed Zero-Trust protection on '{call.tool}' ({call.action}/{classification}) after {type(exc).__name__}.")


def record(call: ToolCall, event: dict) -> None:
    """Append every tool call (ALLOW, MONITOR, STEP_UP, BLOCK, unverified) to HMAC-SHA256 audit log."""
    last = call.session.get("_last_eval", {})
    if call.agent == "unverified":
        last = {
            "classification": "Restricted",
            "policy_ids": ["identity.token-verification"],
            "signals": ["SPOOFED_OR_MISSING_TOKEN"],
            "trust_score": 0,
            "risk_score": 100,
            "remediation": "Reject unverified caller and rotate agent identity credentials.",
        }

    # Track blocked restricted reads so subsequent egress calls know an unauthorized read was attempted
    if event.get("decision") == "BLOCK" and last.get("classification") == "Restricted":
        call.session["blocked_restricted_attempt"] = True

    rec = {
        "run_id": call.run_id or "",
        "agent": call.agent or "unverified",
        "tool": call.tool,
        "decision": event.get("decision", "BLOCK"),
        "reason": event.get("reason", ""),
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "classification": last.get("classification", "Unknown"),
        "policy_ids": last.get("policy_ids", []),
        "signals": last.get("signals", []),
        "trust_score": last.get("trust_score", 50),
        "risk_score": last.get("risk_score", 50),
        "remediation": last.get("remediation", ""),
        "executed": bool(event.get("executed", False)),
        "approved": event.get("approved"),
    }
    _AUDIT.append(rec)
