"""Local tracing: every tool call and handoff goes to logs/trace-<alert>.jsonl (and the console with -v)."""
from __future__ import annotations

import json
import time
from pathlib import Path

from agents import RunContextWrapper, RunHooks

from .case import Case
from . import config


class TraceHooks(RunHooks[Case]):
    def __init__(self, alert_id: str, verbose: bool = False):
        config.LOG_DIR.mkdir(exist_ok=True)
        self.path: Path = config.LOG_DIR / f"trace-{alert_id}.jsonl"
        self.path.write_text("")
        self.verbose = verbose

    def _log(self, **event):
        event["t"] = round(time.time(), 3)
        with self.path.open("a") as f:
            f.write(json.dumps(event, default=str) + "\n")

    async def on_agent_start(self, context: RunContextWrapper[Case], agent):
        self._log(event="agent_start", agent=agent.name)
        if self.verbose:
            print(f"  ▸ {agent.name} agent")

    async def on_tool_start(self, context, agent, tool):
        self._log(event="tool_start", agent=agent.name, tool=tool.name)

    async def on_tool_end(self, context, agent, tool, result):
        self._log(event="tool_end", agent=agent.name, tool=tool.name, result=str(result)[:2000])
        if self.verbose:
            first = str(result).splitlines()[0] if str(result) else ""
            print(f"    · {tool.name}: {first[:100]}")

    async def on_handoff(self, context, from_agent, to_agent):
        self._log(event="handoff", source=from_agent.name, target=to_agent.name)
        if self.verbose:
            print(f"  ⇢ handoff {from_agent.name} → {to_agent.name}")

    async def on_agent_end(self, context, agent, output):
        self._log(event="agent_end", agent=agent.name, output=str(output))
