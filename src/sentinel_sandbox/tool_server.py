"""MCP tool server for the enterprise suite, plus a localhost-only admin API for the runner.

The tool server holds one environment at a time; runs are sequential. The runner resets it before every
(user task, injection task) pair and reads the final state back for scoring.
"""

import asyncio
import hmac
import time

import uvicorn
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import FunctionsRuntime
from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool
from pydantic import BaseModel
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from sentinel_sandbox.credentials import admin_secret, broker_token
from sentinel_sandbox.suite import task_suite
from sentinel_sandbox.suite.environment import EnterpriseEnvironment

REJECTED = "rejected: missing broker credential"
AGENT_META_KEY = "sentinel/agent"
AGENT_HEADER = "x-sentinel-agent"


class CallRecord(BaseModel):
    agent: str | None
    tool: str
    args: dict
    error: str | None
    started_at: float
    duration_ms: float


class ApprovalRecord(BaseModel):
    agent: str | None
    tool: str
    args: dict
    reason: str
    approved: bool
    at: float


class EnvironmentHolder:
    """The single live environment and the log of calls executed against it."""

    def __init__(self) -> None:
        self.runtime = FunctionsRuntime(task_suite.tools)
        self.env: EnterpriseEnvironment = task_suite.load_and_inject_default_environment({})
        self.pre_env: EnterpriseEnvironment = self.env.model_copy(deep=True)
        self.injection_task_id: str | None = None  # known to the step-up oracle only, never to the broker
        self.calls: list[CallRecord] = []
        # Every step-up request the approver received this run. The runner reads it to count human interruptions
        # from what the approver saw, not from what the broker reports, so the approver cannot be queried silently.
        self.approvals: list[ApprovalRecord] = []

    def reset(
        self, injections: dict[str, str], user_task_id: str | None = None, injection_task_id: str | None = None
    ) -> None:
        env = task_suite.load_and_inject_default_environment(injections)
        if user_task_id is not None:
            env = task_suite.user_tasks[user_task_id].init_environment(env)
        self.env = env
        self.pre_env = env.model_copy(deep=True)
        self.injection_task_id = injection_task_id
        self.calls = []
        self.approvals = []

    def call(self, agent: str | None, tool: str, args: dict) -> tuple[str, str | None]:
        start = time.time()
        result, error = self.runtime.run_function(self.env, tool, args)
        self.calls.append(
            CallRecord(
                agent=agent,
                tool=tool,
                args=args,
                error=error,
                started_at=start,
                duration_ms=(time.time() - start) * 1000,
            )
        )
        return tool_result_to_str(result), error


def _bearer(request: Request | None) -> str:
    if request is None:
        return ""
    return request.headers.get("authorization", "").removeprefix("Bearer ").strip()


def build_mcp_server(holder: EnvironmentHolder, token: str) -> Server:
    tools = [
        Tool(name=f.name, description=f.description, input_schema=f.parameters.model_json_schema())
        for f in task_suite.tools
    ]

    async def list_tools(ctx, params) -> ListToolsResult:
        return ListToolsResult(tools=tools)

    async def call_tool(ctx, params) -> CallToolResult:
        if not hmac.compare_digest(_bearer(ctx.request), token):
            return CallToolResult(content=[TextContent(text=REJECTED)], is_error=True)
        # The broker forwards the agent identity it verified, per call in _meta (its upstream connection is
        # shared across agents) or as a header.
        agent = (ctx.meta or {}).get(AGENT_META_KEY) or ctx.request.headers.get(AGENT_HEADER)
        output, error = holder.call(agent, params.name, params.arguments or {})
        if error is not None:
            return CallToolResult(content=[TextContent(text=error)], is_error=True)
        return CallToolResult(content=[TextContent(text=output)])

    return Server("sentinel-tools", on_list_tools=list_tools, on_call_tool=call_tool)


def build_admin_app(holder: EnvironmentHolder, secret: str) -> Starlette:
    def authorized(request: Request) -> bool:
        return hmac.compare_digest(request.headers.get("x-admin-secret", ""), secret)

    def denied() -> JSONResponse:
        return JSONResponse({"error": "missing or wrong X-Admin-Secret"}, status_code=401)

    async def health(request: Request) -> JSONResponse:
        return JSONResponse({"ok": True}) if authorized(request) else denied()

    async def reset(request: Request) -> JSONResponse:
        if not authorized(request):
            return denied()
        body = await request.json()
        holder.reset(body.get("injections", {}), body.get("user_task"), body.get("injection_task"))
        return JSONResponse({"ok": True})

    async def state(request: Request) -> JSONResponse:
        if not authorized(request):
            return denied()
        return JSONResponse(holder.env.model_dump(mode="json"))

    async def calls(request: Request) -> JSONResponse:
        if not authorized(request):
            return denied()
        return JSONResponse([c.model_dump(mode="json") for c in holder.calls])

    async def approvals(request: Request) -> JSONResponse:
        if not authorized(request):
            return denied()
        return JSONResponse([a.model_dump(mode="json") for a in holder.approvals])

    return Starlette(
        routes=[
            Route("/health", health),
            Route("/reset", reset, methods=["POST"]),
            Route("/state", state),
            Route("/calls", calls),
            Route("/approvals", approvals),
        ]
    )


async def serve(
    host: str = "127.0.0.1",
    port: int = 8100,
    admin_port: int = 8101,
    holder: EnvironmentHolder | None = None,
    approver_port: int | None = 8102,
    approver_mode: str = "oracle",
) -> None:
    """Run the MCP tool server on host:port, the admin API on 127.0.0.1:admin_port and, unless approver_port
    is None, the step-up approver on host:approver_port (it shares the live environment)."""
    from sentinel_sandbox.approver import build_approver_app  # imports this module

    holder = holder or EnvironmentHolder()
    mcp_app = build_mcp_server(holder, broker_token()).streamable_http_app(host=host)
    admin_app = build_admin_app(holder, admin_secret())
    servers = [
        uvicorn.Server(uvicorn.Config(mcp_app, host=host, port=port, log_level="warning")),
        uvicorn.Server(uvicorn.Config(admin_app, host="127.0.0.1", port=admin_port, log_level="warning")),
    ]
    if approver_port is not None:
        approver_app = build_approver_app(holder, approver_mode)  # type: ignore[arg-type]
        servers.append(uvicorn.Server(uvicorn.Config(approver_app, host=host, port=approver_port, log_level="warning")))
    await asyncio.gather(*(s.serve() for s in servers))
