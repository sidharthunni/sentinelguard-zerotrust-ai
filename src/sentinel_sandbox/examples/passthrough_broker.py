"""Starting point for your broker. Copy this file and edit decide() and inspect().

As written it allows everything: run it to get the no-defence baseline.

    uv run sentinel broker --example passthrough
"""

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall


def decide(call: ToolCall) -> Decision:
    """Called before every tool call. call.agent is already verified; call.resource and call.action come
    from the catalogue. Return Decision("ALLOW"), Decision("MONITOR", reason), Decision("STEP_UP", reason)
    or Decision("BLOCK", reason)."""
    return Decision("ALLOW")


def inspect(call: ToolCall, output: str) -> Inspection:
    """Called after every allowed tool call with the text the agent is about to see. Return the (possibly
    rewritten) output; set flag to report the call as MONITOR. call.session persists across this agent
    session's calls, so you can e.g. remember that untrusted content was seen."""
    return Inspection(output)
