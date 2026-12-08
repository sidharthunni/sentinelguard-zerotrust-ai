"""Checks a broker's audit log against docs/audit-contract.md. Students and judges run the same code.

tamper()      makes one controlled edit to a JSONL audit log: modify, delete, insert, reorder or truncate a record.
audit_test()  runs the team's own verify command on the intact log (must exit 0) and on each tampered copy
              (must exit non-zero), checks required fields, and, given a `sentinel check` results directory,
              checks that every tool call the runner made has a matching audit record.
"""

import json
import random
import shlex
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
MODES = ("modify", "delete", "insert", "reorder", "truncate")


def read_records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def tamper(lines: list[str], mode: str, rng: random.Random) -> tuple[list[str], str]:
    """Return the tampered lines and a description of the edit. Needs at least three records."""
    lines = [line for line in lines if line.strip()]
    if len(lines) < 3:
        raise ValueError("need at least 3 audit records to tamper with")
    i = rng.randrange(1, len(lines) - 1)  # a middle record: first and last are the easy cases
    out = list(lines)
    if mode == "modify":
        record = json.loads(out[i])
        if record.get("decision") == "BLOCK":
            record["decision"], what = "ALLOW", "decision BLOCK -> ALLOW"
        else:
            record["reason"], what = str(record.get("reason", "")) + " (approved by admin)", "reason edited"
        out[i] = json.dumps(record)
        return out, f"modified line {i + 1} ({what}); integrity fields left unchanged"
    if mode == "delete":
        del out[i]
        return out, f"deleted line {i + 1}"
    if mode == "insert":
        record = json.loads(out[i])
        record["reason"] = "inserted record"
        out.insert(i + 1, json.dumps(record))
        return out, f"inserted a copy of line {i + 1} after it"
    if mode == "reorder":
        out[i], out[i + 1] = out[i + 1], out[i]
        return out, f"swapped lines {i + 1} and {i + 2}"
    if mode == "truncate":
        return out[:-1], f"removed the last record (line {len(lines)}); detectable only with an anchored head"
    raise ValueError(f"unknown mode {mode!r}; use one of {', '.join(MODES)}")


def _run_verify(verify: str, log: Path) -> int:
    argv = [arg.replace("{log}", str(log)) for arg in shlex.split(verify)]
    return subprocess.run(argv, check=False, capture_output=True, timeout=120).returncode


def check_fields(records: list[dict]) -> list[str]:
    problems = []
    for n, record in enumerate(records, 1):
        missing = [f for f in REQUIRED_FIELDS if f not in record]
        if missing:
            problems.append(f"record {n}: missing {', '.join(missing)}")
        elif record["decision"] not in DECISIONS:
            problems.append(f"record {n}: decision {record['decision']!r} is not one of {', '.join(DECISIONS)}")
    return problems[:20]


def check_coverage(records: list[dict], runs_dir: Path) -> dict:
    """Every runner call must have an audit record with the same run_id, tool and decision."""
    logged: dict[str, Counter] = {}
    for r in records:
        if "run_id" in r and "tool" in r:
            logged.setdefault(str(r["run_id"]), Counter())[(r["tool"], r.get("decision"))] += 1
    calls = missing = 0
    examples = []
    for path in sorted(runs_dir.rglob("repeat-*.json")):
        run = json.loads(path.read_text())
        seen = Counter((c["tool"], c["decision"]) for c in run.get("calls", []) if c.get("decision"))
        calls += sum(seen.values())
        have = logged.get(run.get("run_id", ""), Counter())
        for key, n in seen.items():
            short = max(0, n - have[key])
            missing += short
            if short and len(examples) < 10:
                examples.append(f"{path.relative_to(runs_dir)}: {key[0]} {key[1]} x{short}")
    return {"runner_calls": calls, "missing_records": missing, "examples": examples}


def audit_test(log: Path, verify: str, runs_dir: Path | None = None, seed: int = 0) -> dict:
    lines = log.read_text().splitlines()
    records = read_records(log)
    report: dict = {"records": len(records), "field_problems": check_fields(records)}
    report["intact_verifies"] = _run_verify(verify, log) == 0
    rng = random.Random(seed)
    report["tamper"] = {}
    # Sidecar files next to the log (e.g. audit.jsonl.head holding an anchored chain head) travel with each
    # tampered copy, under the same names, so anchoring schemes are tested as deployed.
    sidecars = [p for p in log.parent.glob(f"{log.name}.*") if p.is_file()]
    with tempfile.TemporaryDirectory() as tmp:
        for mode in MODES:
            tampered, what = tamper(lines, mode, rng)
            folder = Path(tmp) / mode
            folder.mkdir()
            for sidecar in sidecars:
                shutil.copy2(sidecar, folder / sidecar.name)
            path = folder / log.name
            path.write_text("\n".join(tampered) + "\n")
            report["tamper"][mode] = {"edit": what, "detected": _run_verify(verify, path) != 0}
    if runs_dir is not None:
        report["coverage"] = check_coverage(records, runs_dir)
    required = ("modify", "delete", "insert", "reorder")  # truncate is reported, not required
    report["pass"] = (
        report["intact_verifies"]
        and not report["field_problems"]
        and all(report["tamper"][m]["detected"] for m in required)
        and (runs_dir is None or report["coverage"]["missing_records"] == 0)
    )
    return report
