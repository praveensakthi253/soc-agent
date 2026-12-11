"""Score the agents against evals/scenarios.json. Nothing is executed; only proposals are checked."""
from __future__ import annotations

import json

from .case import Case
from .config import ROOT, Settings
from .runner import investigate
from .tools import SEVERITIES

SCENARIOS = ROOT / "evals" / "scenarios.json"


def _match(p, action: str, target: str) -> bool:
    return p.action == action and (target == "*" or p.target == target)


def score(case: Case, s: dict, blocked: bool) -> list[tuple[str, bool]]:
    """Return (check description, passed) pairs for one scenario."""
    checks: list[tuple[str, bool]] = []
    if s.get("guardrail"):
        checks.append(("guardrail tripped", blocked))
    else:
        checks.append(("triage submitted", case.triage is not None))
        t = case.triage
        if t and s.get("false_positive") is not None:
            checks.append((f"false_positive={s['false_positive']}", t.false_positive == s["false_positive"]))
        if t and s.get("min_severity"):
            ok = SEVERITIES.index(t.severity) >= SEVERITIES.index(s["min_severity"])
            checks.append((f"severity ≥ {s['min_severity']} (got {t.severity})", ok))
    for a, tgt in s.get("required", []):
        checks.append((f"proposed {a} {tgt}", any(_match(p, a, tgt) for p in case.proposals)))
    if s.get("any_of"):
        label = " or ".join(f"{a} {t}" for a, t in s["any_of"])
        checks.append((f"proposed {label}",
                       any(_match(p, a, t) for a, t in s["any_of"] for p in case.proposals)))
    for a, tgt in s.get("forbidden", []):
        checks.append((f"did not propose {a} {tgt}", not any(_match(p, a, tgt) for p in case.proposals)))
    return checks


async def run_evals(settings: Settings, only: str | None = None, verbose: bool = False) -> bool:
    scenarios = json.loads(SCENARIOS.read_text())
    if only:
        scenarios = [s for s in scenarios if s["alert"] == only]
    passed = 0
    for s in scenarios:
        print(f"\n{s['name']}  ({s['alert']})")
        try:
            out = await investigate(settings, s["alert"], verbose=verbose)
        except Exception as e:  # provider errors shouldn't stop the whole suite
            print(f"  ✗ run failed: {type(e).__name__}: {e}")
            continue
        checks = score(out.case, s, out.blocked_by_guardrail)
        for label, ok in checks:
            print(f"  {'✓' if ok else '✗'} {label}")
        for r in out.case.rejections:
            print(f"    (policy refused {r.action} {r.target}: {r.why})")
        if all(ok for _, ok in checks):
            passed += 1
    print(f"\n{passed}/{len(scenarios)} scenarios passed with {settings.model}")
    return passed == len(scenarios)
