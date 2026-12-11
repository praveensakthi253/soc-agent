"""Run one investigation end to end (without executing anything)."""
from __future__ import annotations

from dataclasses import dataclass

from agents import InputGuardrailTripwireTriggered, MaxTurnsExceeded, Runner
from agents.models.interface import Model

from .case import Case, Proposal
from .config import Settings
from .crew import build_agents, needs_response
from .hooks import TraceHooks
from .intel import Intel
from .sources import AlertSource, JsonAlertSource


@dataclass
class Outcome:
    case: Case
    summary: str
    blocked_by_guardrail: bool = False
    error: str | None = None
    warning: str | None = None


# Small models sometimes write a verdict or "proposed actions" as text instead of calling the tool.
TRIAGE_NUDGE = ("You wrote your verdict as text but did not call submit_triage, so nothing was "
                "recorded. Call submit_triage now with those values, then follow its instructions.")
RESPONSE_NUDGE = ("You described containment actions but did not call propose_action, so nothing "
                  "was proposed. Call propose_action now, once per action. Prose alone does nothing.")


def _nudge_for(case: Case, agent_name: str) -> str | None:
    if agent_name == "Triage" and case.triage is None:
        return TRIAGE_NUDGE
    if agent_name == "Response" and not case.proposals and not case.rejections:
        return RESPONSE_NUDGE
    return None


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
        for _ in range(2):  # at most two nudges per investigation
            nudge = _nudge_for(case, result.last_agent.name)
            if not nudge:
                break
            hooks._log(event="nudge", agent=result.last_agent.name, message=nudge)
            result = await Runner.run(result.last_agent,
                                      result.to_input_list() + [{"role": "user", "content": nudge}],
                                      context=case, hooks=hooks, max_turns=10)
        out = Outcome(case, str(result.final_output or "").strip())
        if needs_response(case) and not case.proposals:
            out.warning = ("triage called for a response but no action was proposed; "
                           "the agent summary may claim actions that were never filed")
        return out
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
