"""State for one investigation, shared with every tool through the run context."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from .config import Settings
from .intel import Intel
from .sources import AlertSource

Severity = Literal["low", "medium", "high", "critical"]
ActionType = Literal["block_ip", "isolate_host", "disable_user", "escalate"]


@dataclass
class Triage:
    severity: Severity
    confidence: float
    false_positive: bool
    techniques: list[str]
    summary: str


@dataclass
class Proposal:
    action: ActionType
    target: str
    reason: str
    status: Literal["proposed", "approved", "denied", "executed", "failed"] = "proposed"
    result: str | None = None


@dataclass
class Rejection:
    action: str
    target: str
    why: str


@dataclass
class Case:
    alert: dict
    source: AlertSource
    intel: Intel
    settings: Settings
    triage: Triage | None = None
    proposals: list[Proposal] = field(default_factory=list)
    rejections: list[Rejection] = field(default_factory=list)
    guardrail_flags: list[str] = field(default_factory=list)
