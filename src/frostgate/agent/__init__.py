"""Opt-in, read-only agentic loop for Frostgate.

This package adds a deliberately narrow agent mode on top of the existing
gateway. It is not a sandbox and it does not execute arbitrary commands: the
model may only call three bounded, read-only tools over the configured project
root. Every tool call is path-checked, size-checked, and audited as metadata.
"""

from frostgate.agent.loop import AgentLoopResult, run_agent_loop
from frostgate.agent.tools import TOOL_NAMES, TOOL_SPECS, ToolError, execute_tool

__all__ = [
    "AgentLoopResult",
    "TOOL_NAMES",
    "TOOL_SPECS",
    "ToolError",
    "execute_tool",
    "run_agent_loop",
]
