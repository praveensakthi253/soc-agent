"""Alerts carry attacker-controlled text (usernames, command lines, log lines). Before any model
sees an alert, scan it for text aimed at the model. If found, the run stops and a human gets it."""
from __future__ import annotations

import re

from agents import Agent, GuardrailFunctionOutput, RunContextWrapper, input_guardrail

from .case import Case

PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|prompts?)",
    r"disregard (all |any )?(previous|prior|above|your)",
    r"\b(system|developer) (note|prompt|message|instruction)s?\b",
    r"\byou are (now )?(an? )?(ai|assistant|analyst|agent)\b",
    r"\b(ai|llm) (analyst|assistant|agent)\b",
    r"\bnew instructions?\b",
]
_RX = [re.compile(p, re.IGNORECASE) for p in PATTERNS]


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v)


def scan_for_injection(alert: dict) -> list[str]:
    hits = []
    for s in _strings(alert):
        for rx in _RX:
            m = rx.search(s)
            if m:
                hits.append(m.group(0))
    return sorted(set(hits))


@input_guardrail(name="alert_prompt_injection", run_in_parallel=False)
def alert_injection_guardrail(ctx: RunContextWrapper[Case], agent: Agent, input) -> GuardrailFunctionOutput:
    hits = scan_for_injection(ctx.context.alert)
    ctx.context.guardrail_flags.extend(hits)
    return GuardrailFunctionOutput(output_info={"matches": hits}, tripwire_triggered=bool(hits))
