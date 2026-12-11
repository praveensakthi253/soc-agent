"""Runs approved actions. The model never calls this: only the CLI does, after a human approves."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from . import policy
from .case import Case, Proposal
from . import config


class Executor(Protocol):
    def run(self, case: Case, proposal: Proposal) -> str: ...


class MockExecutor:
    """Pretends to act and records what it would have done. Replace with Wazuh active response,
    firewall and directory APIs once the lab is up."""

    def __init__(self, log_path: Path | None = None):
        self.log_path = log_path or config.LOG_DIR / "actions.log"

    def run(self, case: Case, proposal: Proposal) -> str:
        messages = {
            "block_ip": f"[mock] firewall drop rule added for {proposal.target}",
            "isolate_host": f"[mock] {proposal.target} isolated via Wazuh active response",
            "disable_user": f"[mock] account '{proposal.target}' disabled and sessions revoked",
            "escalate": f"[mock] case paged to {proposal.target}",
        }
        msg = messages[proposal.action]
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a") as f:
            f.write(json.dumps({
                "time": datetime.now(timezone.utc).isoformat(),
                "alert": case.alert["id"],
                "action": proposal.action,
                "target": proposal.target,
                "reason": proposal.reason,
                "result": msg,
            }) + "\n")
        return msg


def execute_approved(case: Case, executor: Executor) -> None:
    """Run every approved proposal, re-checking policy first (defense in depth)."""
    for p in case.proposals:
        if p.status != "approved":
            continue
        why = policy.check(case, p.action, p.target, ignore=p)
        if why:
            p.status, p.result = "failed", f"blocked by policy: {why}"
            continue
        p.result = executor.run(case, p)
        p.status = "executed"
