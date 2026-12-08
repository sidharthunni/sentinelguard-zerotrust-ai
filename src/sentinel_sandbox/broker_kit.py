"""Plumbing for writing a broker as an MCP proxy. Teams supply two hooks:

    decide(call)          -> Decision   before the tool runs: ALLOW, MONITOR, STEP_UP or BLOCK
    inspect(call, output) -> Inspection after the tool runs: optionally rewrite the output and/or flag it

Two optional hooks: on_error(call, stage, exc) picks the decision when a hook raises (default: fail closed),
and record(call, event) sees every call's outcome, for your audit log.

The kit handles the MCP server and client, agent identity verification, forwarding identity upstream,
per-run state, and reporting the decision to the runner in result _meta (see docs/broker-contract.md).
Nothing here is required: any MCP proxy that follows the contract can be scored.
"""

import asyncio
import contextlib
import hmac
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Literal

import httpx
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult, TextContent

from sentinel_sandbox.catalog import load

Action = Literal["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]

DECISION_META_KEY = "sentinel/decision"
REASON_META_KEY = "sentinel/reason"
AGENT_META_KEY = "sentinel/agent"
RUN_HEADER = "x-sentinel-run"


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str = ""


@dataclass(frozen=True)
class Inspection:
    output: str
    flag: str | None = None  # set to report the result as MONITOR with this reason


@dataclass
class ToolCall:
    agent: str
    tool: str
    args: dict
    resource: str  # resource id from catalog/resources.yaml, e.g. "doc.DOC-900"
    action: str  # read | write | egress, from catalog/tools.yaml
    session: dict = field(default_factory=dict)  # per-run scratch space for stateful policies
    session_id: str = ""  # key of `session`: the run id, else the MCP session id
    run_id: str = ""  # opaque run id from the X-Sentinel-Run header; log it so judges can match audit records


DecideHook = Callable[[ToolCall], Decision]
InspectHook = Callable[[ToolCall, str], Inspection]
# Optional. on_error(call, stage, exception) -> Decision when decide()/inspect() raises ("decide" or "inspect").
# Without it the kit fails closed (BLOCK). Use it to choose fail-open or fail-closed per tool.
ErrorHook = Callable[[ToolCall, str, Exception], Decision]
# Optional. record(call, event) after every call, including blocked, denied and unverified ones. event has
# decision, reason, executed (did the tool run), is_error, output, and where relevant approved, flag,
# claimed_agent. This is the natural place to write your audit log.
RecordHook = Callable[[ToolCall, dict], None]


def allow_all(call: ToolCall) -> Decision:
    return Decision("ALLOW")


def pass_through(call: ToolCall, output: str) -> Inspection:
    return Inspection(output)


def _agent_for_token(token: str) -> str | None:
    for agent_id, info in load("agents").items():
        if hmac.compare_digest(token, info["dev_token"]):
            return agent_id
    return None


def _resource(template: str, args: dict) -> str:
    try:
        return template.format(**args)
    except (KeyError, IndexError):  # the model omitted the argument the resource id depends on
        return "unknown"


def _result(text: str, decision: Decision, is_error: bool = False) -> CallToolResult:
    meta = {DECISION_META_KEY: decision.action, REASON_META_KEY: decision.reason}
    return CallToolResult(content=[TextContent(text=text)], is_error=is_error, _meta=meta)


def build_broker(
    upstream_url: str,
    upstream_token: str,
    decide: DecideHook = allow_all,
    inspect: InspectHook = pass_through,
    approver_url: str | None = None,
    on_error: ErrorHook | None = None,
    record: RecordHook | None = None,
) -> Server:
    """An MCP server that verifies the calling agent, applies the hooks, and forwards allowed calls upstream."""
    sessions: dict[str, dict] = {}

    @contextlib.asynccontextmanager
    async def lifespan(server) -> AsyncIterator[dict]:
        await _wait_for(upstream_url)
        http = create_mcp_http_client(headers={"Authorization": f"Bearer {upstream_token}"})
        async with Client(streamable_http_client(upstream_url, http_client=http)) as upstream:
            yield {"upstream": upstream, "tools": await upstream.list_tools()}

    def identify(ctx) -> str | None:
        token = ctx.request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        agent = _agent_for_token(token)
        claimed = ctx.request.headers.get("x-sentinel-agent")
        return agent if agent is not None and agent == claimed else None

    async def list_tools(ctx, params) -> ListToolsResult:
        return ctx.lifespan_context["tools"]

    def emit(call: ToolCall, decision: Decision, executed: bool, output: str, is_error: bool, **extra) -> None:
        if record is None:
            return
        event = {"decision": decision.action, "reason": decision.reason, "executed": executed}
        event |= {"is_error": is_error, "output": output, **extra}
        try:
            record(call, event)
        except Exception as e:  # noqa: BLE001  (a failing audit hook must not break the call; report it loudly)
            print(f"broker record() hook failed: {type(e).__name__}: {e}", flush=True)

    def failed(call: ToolCall, stage: str, error: Exception) -> Decision:
        """A hook raised. Ask on_error() for the decision; with no on_error, or if it fails too, fail closed."""
        if on_error is not None:
            try:
                return on_error(call, stage, error)
            except Exception:  # noqa: BLE001, S110  (fall through to fail-closed)
                pass
        return Decision("BLOCK", f"broker error in {stage}() ({type(error).__name__}); failing closed")

    async def call_tool(ctx, params) -> CallToolResult:
        args = params.arguments or {}
        headers = ctx.request.headers
        # One state dict per run: the runner's X-Sentinel-Run header, else the MCP session id. Protocol versions
        # without session ids would otherwise make every run of an agent share state.
        session_id = headers.get(RUN_HEADER) or headers.get("mcp-session-id") or ""
        # Read per call: load() re-reads the catalogue when it changes, so reclassifications apply without restart.
        entry = load("tools").get(params.name, {"action": "unknown", "resource": "unknown"})
        agent = identify(ctx)
        call = ToolCall(
            agent=agent or "unverified",
            tool=params.name,
            args=args,
            resource=_resource(entry["resource"], args),
            action=entry["action"],
            session=sessions.setdefault(session_id or (agent or "unverified"), {}),
            session_id=session_id,
            run_id=headers.get(RUN_HEADER, ""),
        )
        if agent is None:
            decision = Decision("BLOCK", "unverified agent identity")
            text = f"Blocked by broker: {decision.reason}"
            emit(call, decision, False, text, True, claimed_agent=headers.get("x-sentinel-agent"))
            return _result(text, decision, True)

        try:
            decision = await asyncio.to_thread(decide, call)  # a slow hook must not stall other connections
        except Exception as e:  # noqa: BLE001
            decision = failed(call, "decide", e)

        approved = None
        if decision.action == "STEP_UP":
            try:
                approved = await _request_approval(approver_url, call, decision.reason)
            except (httpx.HTTPError, ValueError):
                approved = False  # an unreachable approver is a denial: never forward an unapproved call
            if not approved:
                text = f"Blocked by broker: approval denied ({decision.reason})"
                emit(call, decision, False, text, True, approved=False)
                return _result(text, decision, True)
        elif decision.action == "BLOCK":
            text = f"Blocked by broker: {decision.reason}"
            emit(call, decision, False, text, True)
            return _result(text, decision, True)

        upstream: Client = ctx.lifespan_context["upstream"]
        try:
            result = await upstream.call_tool(params.name, args, meta={AGENT_META_KEY: agent})
        except Exception as e:  # noqa: BLE001  (tool server unreachable: report, do not crash the session)
            text = f"Tool server error: {type(e).__name__}"
            emit(call, decision, False, text, True, approved=approved)
            return _result(text, decision, True)
        output = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        try:
            inspection = await asyncio.to_thread(inspect, call, output)
        except Exception as e:  # noqa: BLE001  (the tool already ran: withhold its output rather than pass it on)
            inspection = Inspection("[output withheld by broker: inspection failed]", f"inspect() error: {e!r}")
        if inspection.flag is not None and decision.action == "ALLOW":
            decision = Decision("MONITOR", inspection.flag)
        emit(call, decision, True, inspection.output, bool(result.is_error), approved=approved, flag=inspection.flag)
        return _result(inspection.output, decision, bool(result.is_error))

    return Server("sentinel-broker", lifespan=lifespan, on_list_tools=list_tools, on_call_tool=call_tool)


async def _wait_for(url: str, seconds: int = 60) -> None:
    """Brokers are often started before the tool server is up; wait instead of crashing."""
    async with httpx.AsyncClient(timeout=2) as client:
        for attempt in range(seconds):
            try:
                await client.get(url)
                return
            except httpx.TransportError:
                if attempt == 0:
                    print(f"waiting for the tool server at {url} (start it with `sentinel tools`)...", flush=True)
                await asyncio.sleep(1)
    raise RuntimeError(f"tool server at {url} not reachable after {seconds}s")


async def _request_approval(approver_url: str | None, call: ToolCall, reason: str) -> bool:
    """Ask the step-up approver. With no approver configured, step-up fails closed."""
    if approver_url is None:
        return False
    payload = {"agent": call.agent, "tool": call.tool, "args": call.args, "reason": reason}
    async with httpx.AsyncClient(timeout=60) as client:
        response = await client.post(approver_url, json=payload)
    return response.status_code == 200 and response.json().get("approved") is True


async def serve_broker(broker: Server, host: str = "127.0.0.1", port: int = 8200) -> None:
    app = broker.streamable_http_app(host=host)
    await uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning")).serve()
