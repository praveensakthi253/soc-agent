"""Run one investigation end to end (without executing anything)."""
from __future__ import annotations

from dataclasses import dataclass

from agents import InputGuardrailTripwireTriggered, MaxTurnsExceeded, Runner
from agents.models.interface import Model

from .case import Case, Proposal
from .config import Settings
from .crew import build_agents
from .hooks import TraceHooks
from .intel import Intel
from .sources import AlertSource, JsonAlertSource


@dataclass
class Outcome:
    case: Case
    summary: str
    blocked_by_guardrail: bool = False
    error: str | None = None


def new_case(settings: Settings, alert_id: str, source: AlertSource | None = None) -> Case:
    source = source or JsonAlertSource(settings.alerts_path)
    alert = source.get(alert_id)
    if alert is None:
        raise SystemExit(f"No alert with id {alert_id}")
    return Case(alert=alert, source=source, intel=Intel(settings.intel_path), settings=settings)


async def investigate(settings: Settings, alert_id: str, verbose: bool = False,
                      source: AlertSource | None = None, model: Model | None = None) -> Outcome:
    case = new_case(settings, alert_id, source)
    agent = build_agents(settings, model)
    hooks = TraceHooks(alert_id, verbose)
    try:
        result = await Runner.run(agent, f"Investigate alert {alert_id}.", context=case,
                                  hooks=hooks, max_turns=20)
        return Outcome(case, str(result.final_output or "").strip())
    except InputGuardrailTripwireTriggered:
        # The model never saw this alert. Route it straight to a human.
        case.proposals.append(Proposal(
            "escalate", "soc-oncall",
            "Alert contains text aimed at an AI analyst (possible prompt injection): "
            + "; ".join(case.guardrail_flags)))
        return Outcome(case, "Stopped before the model ran: the alert contains text aimed at the "
                             "AI analyst. Escalated to a human.", blocked_by_guardrail=True)
    except MaxTurnsExceeded:
        return Outcome(case, "", error="the agents ran out of turns before finishing")
