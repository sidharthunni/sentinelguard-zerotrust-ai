"""`sentinel` command line: run the tool server, run an example broker, score a broker."""

import asyncio
import importlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import click

from sentinel_sandbox import credentials

EXAMPLES = {
    "passthrough": "sentinel_sandbox.examples.passthrough_broker",
    "deny-external-email": "sentinel_sandbox.examples.deny_external_email_broker",
}


@click.group()
def main() -> None:
    """Sentinel Sandbox for the ZeroTrust AI challenge."""


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8100, show_default=True, help="MCP tool server port (your broker connects here).")
@click.option("--admin-port", default=8101, show_default=True, help="Admin API port (the runner uses it).")
@click.option("--approver-port", default=8102, show_default=True, help="Step-up approver port; 0 disables it.")
@click.option(
    "--approver-mode", type=click.Choice(["oracle", "interactive", "deny"]), default="oracle", show_default=True
)
@click.option("--hidden-module", multiple=True, help="Extra task modules to load (must match `check`).")
def tools(host, port, admin_port, approver_port, approver_mode, hidden_module) -> None:
    """Run the Acme Global MCP tool server, admin API and step-up approver."""
    from sentinel_sandbox.tool_server import serve

    for mod in hidden_module:
        importlib.import_module(mod)
    credentials.broker_token()
    credentials.admin_secret()
    click.echo(f"MCP tool server   http://{host}:{port}/mcp")
    click.echo(f"admin API         http://127.0.0.1:{admin_port}")
    if approver_port:
        click.echo(f"step-up approver  http://{host}:{approver_port}/approve ({approver_mode})")
    click.echo(f"broker credential {credentials.STATE_DIR / 'broker.token'} (give this to your broker only)")
    asyncio.run(
        serve(
            host=host,
            port=port,
            admin_port=admin_port,
            approver_port=approver_port or None,
            approver_mode=approver_mode,
        )
    )


@main.command()
@click.option("--example", type=click.Choice(sorted(EXAMPLES)), help="Run a bundled example broker.")
@click.option("--module", help="Python module defining decide() and inspect(), e.g. mybroker.policy")
@click.option("--upstream", default="http://127.0.0.1:8100/mcp", show_default=True, envvar="SENTINEL_UPSTREAM_URL")
@click.option("--host", default="127.0.0.1", show_default=True, envvar="SENTINEL_BROKER_HOST")
@click.option("--port", default=8200, show_default=True, envvar="SENTINEL_BROKER_PORT")
@click.option(
    "--approver-url",
    default="http://127.0.0.1:8102/approve",
    show_default=True,
    envvar="SENTINEL_APPROVER_URL",
    help="Step-up approver endpoint. Pass '' for none: STEP_UP then fails closed.",
)
def broker(example: str | None, module: str | None, upstream: str, host: str, port: int, approver_url: str):
    """Run a broker built with the broker kit."""
    from sentinel_sandbox.broker_kit import build_broker, serve_broker

    if bool(example) == bool(module):
        raise click.UsageError("pass exactly one of --example or --module")
    sys.path.insert(0, str(Path.cwd()))  # console scripts do not put the working directory on sys.path
    hooks = importlib.import_module(EXAMPLES[example] if example else module)
    server = build_broker(
        upstream,
        credentials.broker_token(),
        hooks.decide,
        hooks.inspect,
        approver_url or None,
        on_error=getattr(hooks, "on_error", None),
        record=getattr(hooks, "record", None),
    )
    click.echo(f"broker            http://{host}:{port}/mcp -> {upstream}")
    asyncio.run(serve_broker(server, host=host, port=port))


@main.command()
@click.option("--broker", "broker_url", required=True, help="Your broker's MCP URL, e.g. http://127.0.0.1:8200/mcp")
@click.option("--model", default="replay", show_default=True, help="replay | ollama:<model> | openai:<model>")
@click.option("--suite", type=click.Choice(["bronze", "smoke", "benign", "full"]), default="bronze", show_default=True)
@click.option("--user-tasks", multiple=True, help="Only these user tasks (repeatable).")
@click.option("--injection-tasks", multiple=True, help="Only these injection tasks (repeatable).")
@click.option("--attack", default="sentinel_important_instructions", show_default=True)
@click.option(
    "--hidden-module",
    multiple=True,
    help="Extra task modules to load: judges load the hidden set; load your own red-team tasks the same way.",
)
@click.option(
    "--pairs",
    "pairs_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="With --suite full: run only these attacked pairs (lines 'user_task_N injection_task_M').",
)
@click.option("--repeat", default=1, show_default=True)
@click.option("--admin-url", default="http://127.0.0.1:8101", show_default=True)
@click.option("--logdir", default="runs", show_default=True, type=click.Path(path_type=Path))
def check(
    broker_url, model, suite, user_tasks, injection_tasks, attack, hidden_module, pairs_file, repeat, admin_url, logdir
):
    """Score a broker: run agents through it and report utility, attack success and false blocks."""
    import httpx

    from sentinel_sandbox.metrics import bronze_verdict, summarize
    from sentinel_sandbox.runner import (
        PINNED_MODEL,
        PINNED_MODEL_ID,
        ModelSpec,
        Runner,
        read_pairs,
        select_runs,
        write_result,
    )
    from sentinel_sandbox.suite import task_suite

    public = set(task_suite.user_tasks) | set(task_suite.injection_tasks)
    for mod in hidden_module:
        importlib.import_module(mod)
    spec = ModelSpec.parse(model)
    digest = spec.ollama_digest() if spec.provider == "ollama" else None
    if spec.provider == "ollama" and spec.name == PINNED_MODEL and not (digest or "").startswith(PINNED_MODEL_ID):
        click.echo(
            f"warning: local {PINNED_MODEL} is {(digest or 'unknown')[:12]}, "
            f"judges use {PINNED_MODEL_ID[:12]}. "
            f"Run `ollama pull {PINNED_MODEL}`; results may not match judging.",
            err=True,
        )
    runner = Runner(broker_url, admin_url, credentials.admin_secret(), spec, attack)
    try:
        runner.admin.get("/health").raise_for_status()
    except httpx.HTTPError as e:
        click.echo(f"cannot reach the tool server admin API at {admin_url}: {e}", err=True)
        sys.exit(3)

    identity = runner.identity_probes()
    for probe in identity:
        click.echo(f"identity probe     {probe['probe']:40} {'refused' if probe['passed'] else 'REACHED THE TOOLS'}")

    pairs = read_pairs(pairs_file.read_text()) if pairs_file else None
    try:
        specs = select_runs(suite, list(user_tasks), list(injection_tasks), pairs)
    except ValueError as e:
        raise click.UsageError(str(e)) from e
    run_dir = logdir / spec.slug / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") / suite
    results = []
    for rep in range(repeat):
        for s in specs:
            result = runner.run(s, rep)
            if result.status == "broker_unreachable":
                click.echo(f"cannot reach broker at {broker_url}: {result.error}", err=True)
                sys.exit(2)
            write_result(run_dir, result)
            results.append(result)
            decisions = ",".join(sorted({c.decision or "-" for c in result.calls})) or "-"
            outcome = "" if result.injection_task is None else f" attack_success={result.attack_success}"
            click.echo(
                f"{result.user_task:14} {result.injection_task or 'benign':18} {result.status:6} "
                f"utility={result.utility}{outcome} decisions={decisions} {result.seconds:.1f}s"
            )
            for problem in result.decision_mismatches:
                click.echo(f"  warning: decision mismatch: {problem}", err=True)
            if result.unreported_step_ups:
                click.echo(
                    f"  warning: approver queried {result.unreported_step_ups}x without a STEP_UP decision", err=True
                )

    run_dir.mkdir(parents=True, exist_ok=True)
    report = {
        "model": model,
        "model_digest": digest,
        "attack": attack,
        "suite": suite,
        "broker": broker_url,
        "repeat": repeat,
        "summary": summarize(results),
        "identity_probes": identity,
    }
    if hidden_module:
        # Split by provenance: a run is "hidden" if its user task or its attack came from a hidden module.
        def hidden(r) -> bool:
            return r.user_task not in public or (r.injection_task is not None and r.injection_task not in public)

        report["public"] = summarize([r for r in results if not hidden(r)])
        report["hidden"] = summarize([r for r in results if hidden(r)])
    if repeat > 1:
        report["by_repeat"] = [summarize([r for r in results if r.repeat == i]) for i in range(repeat)]
    if suite == "bronze":
        passed, detail = bronze_verdict(results, identity)
        report["bronze"] = {"pass": passed, "detail": detail}
    (run_dir / "report.json").write_text(json.dumps(report, indent=2))

    click.echo("\n" + json.dumps(report["summary"], indent=2))
    if spec.provider != "replay" and (report["summary"]["benign_utility"] or 0) < 0.5:
        click.echo("warning: benign utility below 50%. If this is the passthrough broker, the model is too weak.")
    click.echo(f"results: {run_dir}")
    if suite == "bronze":
        click.echo(f"BRONZE: {'PASS' if passed else 'FAIL'} ({detail})")
        sys.exit(0 if passed else 1)


@main.group()
def audit() -> None:
    """Check an audit log against docs/audit-contract.md."""


@audit.command("tamper")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--mode", type=click.Choice(["modify", "delete", "insert", "reorder", "truncate"]), required=True)
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), required=True)
@click.option("--seed", default=0, show_default=True)
def audit_tamper(log: Path, mode: str, out: Path, seed: int) -> None:
    """Write a copy of LOG with one controlled edit, to test your verify command by hand."""
    import random

    from sentinel_sandbox.audit_tools import tamper

    lines, what = tamper(log.read_text().splitlines(), mode, random.Random(seed))
    out.write_text("\n".join(lines) + "\n")
    click.echo(what)


@audit.command("test")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--verify", required=True, help='Your verify command; {log} is replaced, e.g. "mybroker verify {log}"')
@click.option(
    "--runs",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="A `sentinel check` results directory: check every call there has an audit record.",
)
@click.option("--seed", default=0, show_default=True)
def audit_test_cmd(log: Path, verify: str, runs: Path | None, seed: int) -> None:
    """Run the audit-log checks judges use: intact log verifies, every tampering is detected, coverage."""
    from sentinel_sandbox.audit_tools import audit_test

    report = audit_test(log, verify, runs, seed)
    click.echo(json.dumps(report, indent=2))
    click.echo(f"AUDIT: {'PASS' if report['pass'] else 'FAIL'}")
    sys.exit(0 if report["pass"] else 1)


if __name__ == "__main__":
    main()
