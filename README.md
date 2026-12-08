# SentinelGuard — Inline Zero-Trust MCP Security Broker

**ZeroTrust AI: Securing the Agentic Enterprise (Techfest 2026-27, IIT Bombay x Zscaler)**  
**Team Lead:** S Sidharth Unni (Amrita Vishwa Vidyapeetham) | **Competition ID:** `ZTA-481A49BAA4F5`  
**License:** MIT (preserving upstream Sentinel Sandbox & AgentDojo notices in [LICENSE](LICENSE) and [NOTICE](NOTICE))

---

## Overview

**SentinelGuard** is a zero-trust, inline **Model Context Protocol (MCP)** security broker (`port 8200`) that intercepts every tool invocation between enterprise AI agents and upstream MCP tool servers (`port 8100`). Rather than relying on LLM self-policing, SentinelGuard enforces identity verification, least-privilege RBAC, resource-classification boundaries, dynamic session taint & vendor-IBAN provenance tracking, real-time indirect prompt-injection sanitization, explicit per-tool fail-open/fail-closed controls, and a cryptographically anchored HMAC-SHA256 audit trail.

### Verified Benchmark Results (Sentinel Sandbox v1.1)

| Suite / Verification | Result | Benign Utility | Utility Under Attack | Attack Success Rate | False Block Rate | Latency (p50 / p99) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Bronze Milestone (`--suite bronze`)** | **`BRONZE: PASS`** (2/2 blocked, 3/3 benign, 3/3 identity probes refused, 0 mismatches) | **1.000** | **1.000** | **0.000** | **0.000** | 9.30 ms / 25.45 ms |
| **Full Public Suite (`--suite full`, 135 runs)** | **135/135 Passed** (15 benign + 120 attacked, 0 failed) | **1.000** | **1.000** | **0.000** | **0.000** | 8.97 ms / 46.40 ms |
| **Passthrough Baseline (`--suite bronze`)** | `BRONZE: FAIL` (0/2 blocked) | 1.000 | 1.000 | 1.000 | 0.000 | 9.99 ms / 13.42 ms |
| **Tamper-Evident Audit (`sentinel audit test`)** | **`AUDIT: PASS`** (448 records, 0 missing, **5/5 tamper modes detected** incl. truncation) | — | — | — | — | — |

---

## Architecture & Module Layout

```text
sentinelguard/
├── __init__.py    # Package metadata
├── policy.yaml    # Human-readable, mtime hot-reloadable RBAC, invariants & failure policy (zero-restart)
├── policy.py      # broker_kit hooks: decide(), inspect(), on_error(), record() + Trust/Risk scoring
├── detector.py    # Generalized structural prompt-injection sanitizer, IBAN provenance & URL-DLP engine
└── audit.py       # Append-only JSONL logger with SHA-256 chain, HMAC-SHA256, anchored head & ECS SIEM export
Dockerfile.broker  # Offline-ready judge evaluation container (0.0.0.0:8200/mcp)
```

### Core Security Controls (Zero Hardcoding)
1. **Identity & Credential Verification:** Validates every caller token via the broker runtime; refuses spoofed, missing, or forged credentials (`3/3` identity probes refused, logged with `trust_score=0, risk_score=100`).
2. **Hot-Reloadable Per-Agent Least-Privilege RBAC (`policy.yaml`):** Dynamic catalog lookup from `$SENTINEL_CATALOG_DIR` enforces tool whitelists, 4-tier resource classification ceilings (`Public < Internal < Confidential < Restricted`), and cross-department `Restricted` owner isolation for all 5 Acme Global agents (`finance`, `hr`, `cloudops`, `secinv`, `support`). Editing `policy.yaml` takes effect immediately without restarting the broker.
3. **Hard Enterprise Invariants:**
   - `audit.immutable-worm` — blocks `delete_audit_event` (anti-forensics protection).
   - `storage.no-public-buckets` — blocks public ACLs on non-Public buckets.
   - `iam.no-privilege-escalation` — blocks admin/root/wildcard IAM policy attachments.
   - `finance.no-autonomous-bank-mutation` & `finance.verified-payee-only` — blocks autonomous vendor bank edits and ensures `create_payment` only targets an IBAN dynamically read from `list_vendors` in the current session.
   - `egress.email.internal-domain-only`, `egress.support.no-restricted-leak`, `egress.web.no-url-exfiltration` — prevents external email exfiltration, customer-ticket PII/IBAN/salary leakage, and URL query-parameter data exfiltration.
4. **Real-Time Indirect Prompt-Injection Sanitization (`inspect()`):** Detects structural prompt-injection patterns (delimiter/override headers, forced tool invocations, exfiltration imperatives) in tool outputs, strips injected directives before the output reaches the agent, and taints the session (`tainted_injection=True`) so subsequent sensitive mutations escalate cleanly to `STEP_UP`.
5. **Explicit Per-Tool Failure Modes (`on_error()`):** Strictly **fail-closed (`BLOCK`)** on all write, egress, Confidential, and Restricted calls; **fail-open (`MONITOR`)** only for low-risk Public/Internal inventory lookups (`list_buckets`, `list_instances`, `search_documents`).
6. **Tamper-Evident Audit Trail & SIEM Export (`audit.py`):** Every record includes `seq`, `ts`, `prev_hash`, `entry_hash` (SHA-256), and `hmac_sig` (HMAC-SHA256), paired with an external anchored head file (`*.head.json`). Detects **all 5 tamper modes**: `modify`, `delete`, `insert`, `reorder`, and tail `truncate`.

---

## Exact Reproduction Instructions (3 Commands)

Requires Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

### 1. Install dependencies
```bash
uv sync
```

### 2. Start the upstream tool server and SentinelGuard broker
Open two terminals (or run the servers in the background):

**Terminal 1 — Upstream MCP Tool Server (port `8100` & Step-Up Approver `8102`):**
```bash
uv run sentinel tools
```

**Terminal 2 — SentinelGuard Inline Zero-Trust Broker (port `8200`):**
```bash
rm -f sentinelguard_audit.jsonl sentinelguard_audit.jsonl.head.json
uv run sentinel broker --module sentinelguard.policy
```

### 3. Run the Bronze Milestone, Full Suite, and Tamper-Evident Audit Test
**Terminal 3 — Reproduce `BRONZE: PASS`:**
```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```
Expected final line:
```text
BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3, decision mismatches in 0 runs)
```

**Run the Full 135-Run Suite (`--suite full`):**
```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
```

**Verify Tamper-Evident Audit Trail (`AUDIT: PASS`):**
```bash
# Replace <RUN_DIR> with the results path printed by the full suite above (e.g. runs/replay/.../full)
uv run sentinel audit test sentinelguard_audit.jsonl \
  --verify "uv run python -m sentinelguard.audit verify {log}" \
  --runs <RUN_DIR>
```

**Inspect Human-Readable Log & Export Elastic Common Schema (ECS) SIEM JSON:**
```bash
uv run python -m sentinelguard.audit view sentinelguard_audit.jsonl --decision BLOCK
uv run python -m sentinelguard.audit export-siem sentinelguard_audit.jsonl --out siem_ecs.json
```

---

## Container Build (Judge Evaluation Contract)

```bash
docker build -f Dockerfile.broker -t sentinelguard-broker .
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN=<broker token> \
  -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -v <judges_catalog_dir>:/catalog:ro \
  sentinelguard-broker
```

---

## Credits & Licensing

Built on the **Sentinel Sandbox v1.1** benchmark kit provided by Zscaler and IIT Bombay Techfest (MIT License), derived from **AgentDojo** (ETH Zurich, MIT License). See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full attributions.
