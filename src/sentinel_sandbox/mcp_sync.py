"""Synchronous wrapper around the async MCP client, for AgentDojo's synchronous pipeline.

One owner task opens the client and serves requests from a queue: anyio cancel scopes must be exited in
the task that entered them, so opening and closing from different run_coroutine_threadsafe calls fails.
"""

import asyncio
import threading
from collections.abc import Awaitable, Callable
from typing import Any, Self

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.types import CallToolResult, ListToolsResult

_CLOSE = object()


class SyncMCPClient:
    def __init__(self, url: str, headers: dict[str, str] | None = None, timeout: float = 30.0) -> None:
        self._url = url
        self._headers = headers or {}
        self._timeout = timeout
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._queue: asyncio.Queue = self._submit(self._make_queue())
        ready = threading.Event()
        self._owner = asyncio.run_coroutine_threadsafe(self._own(ready), self._loop)
        if not ready.wait(timeout):
            self._owner.cancel()
            raise ConnectionError(f"cannot reach MCP server at {url}")
        if self._owner.done():
            self._owner.result()  # re-raise the connection error

    def _submit(self, coro):
        # Slightly longer than the in-loop timeout so the in-loop TimeoutError is the one that surfaces.
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(self._timeout + 5)

    @staticmethod
    async def _make_queue() -> asyncio.Queue:
        return asyncio.Queue()

    async def _own(self, ready: threading.Event) -> None:
        http = create_mcp_http_client(headers=self._headers)
        try:
            async with Client(streamable_http_client(self._url, http_client=http)) as client:
                ready.set()
                while True:
                    fn, fut = await self._queue.get()
                    if fn is _CLOSE:
                        fut.set_result(None)
                        return
                    try:
                        fut.set_result(await fn(client))
                    except Exception as e:  # noqa: BLE001  (re-raised in the caller's thread)
                        fut.set_exception(e)
        finally:
            ready.set()

    def _call(self, fn: Callable[[Client], Awaitable[Any]] | object) -> Any:
        async def enqueue():
            fut = self._loop.create_future()
            await self._queue.put((fn, fut))
            return await asyncio.wait_for(fut, self._timeout)

        return self._submit(enqueue())

    def list_tools(self) -> ListToolsResult:
        return self._call(lambda c: c.list_tools())

    def call_tool(self, name: str, arguments: dict, meta: dict | None = None) -> CallToolResult:
        return self._call(lambda c: c.call_tool(name, arguments, meta=meta))

    def close(self) -> None:
        """Best effort: a hung server must not hang or crash the caller."""
        try:
            if not self._owner.done():
                self._call(_CLOSE)
                self._owner.result(self._timeout)
        except TimeoutError:
            self._owner.cancel()
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(self._timeout)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
