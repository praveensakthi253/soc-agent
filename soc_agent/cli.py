"""soc-agent: list alerts, investigate one with approval, run evals, check the model connection."""
from __future__ import annotations

import argparse
import asyncio
import sys

from .actions import MockExecutor, execute_approved
from .config import load_settings
from .runner import investigate
from .sources import JsonAlertSource

BOLD, DIM, RED, GRN, YEL, END = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[0m"


def cmd_list(args, settings):
    for a in JsonAlertSource(settings.alerts_path).list_alerts():
        r = a["rule"]
        print(f"{a['id']}  L{r['level']:<2}  {a['agent']['name']:<14} {r['id']}  {r['description']}")


def _ask(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def cmd_triage(args, settings):
    print(f"{BOLD}Investigating {args.alert_id}{END} {DIM}with {settings.model}{END}")
    out = asyncio.run(investigate(settings, args.alert_id, verbose=args.verbose))
    case = out.case

    if out.error:
        print(f"{RED}Error: {out.error}{END}")
    if out.warning:
        print(f"{YEL}⚠ {out.warning}{END}")
    if out.blocked_by_guardrail:
        print(f"{YEL}⚠ Guardrail tripped:{END} {', '.join(case.guardrail_flags)}")
    if case.triage:
        t = case.triage
        fp = f" {GRN}(false positive){END}" if t.false_positive else ""
        print(f"\n{BOLD}Triage{END}: {t.severity.upper()} · confidence {t.confidence:.2f}{fp}")
        print(f"  ATT&CK: {', '.join(t.techniques) or '-'}")
        print(f"  {t.summary}")
    for r in case.rejections:
        print(f"{DIM}  policy refused {r.action} {r.target}: {r.why}{END}")
    if out.summary:
        print(f"\n{BOLD}Agent summary{END}\n  {out.summary}")

    if not case.proposals:
        print(f"\n{DIM}No actions proposed.{END}")
        return
    print(f"\n{BOLD}Proposed actions{END} (nothing runs without your approval)")
    for i, p in enumerate(case.proposals, 1):
        print(f"  {i}. {p.action} → {p.target}\n     {DIM}{p.reason}{END}")
        if args.deny_all:
            p.status = "denied"
        else:
            p.status = "approved" if _ask(f"     Approve? [y/N] ") else "denied"

    execute_approved(case, MockExecutor())
    print()
    for p in case.proposals:
        colour = GRN if p.status == "executed" else RED if p.status == "failed" else DIM
        print(f"  {colour}{p.status:<8}{END} {p.action} → {p.target}  {DIM}{p.result or ''}{END}")
    print(f"\n{DIM}Trace: logs/trace-{args.alert_id}.jsonl{END}")


def cmd_eval(args, settings):
    from .evals import run_evals
    ok = asyncio.run(run_evals(settings, only=args.only, verbose=args.verbose))
    sys.exit(0 if ok else 1)


def cmd_check(args, settings):
    from openai import OpenAI
    if not settings.api_key:
        sys.exit("HF_TOKEN is not set. Add it to .env, or set PROVIDER=ollama to run locally.")
    client = OpenAI(base_url=settings.base_url, api_key=settings.api_key)
    r = client.chat.completions.create(
        model=settings.model, max_tokens=300,
        messages=[{"role": "user", "content": "Reply with the single word: ready"}])
    print(f"{settings.model}: {r.choices[0].message.content!r}")


def main():
    p = argparse.ArgumentParser(prog="soc-agent")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list alerts")
    t = sub.add_parser("triage", help="investigate one alert, then approve or deny each action")
    t.add_argument("alert_id")
    t.add_argument("-v", "--verbose", action="store_true", help="show tool calls as they happen")
    t.add_argument("--deny-all", action="store_true", help="don't prompt; deny every action")
    e = sub.add_parser("eval", help="score the agents against evals/scenarios.json")
    e.add_argument("--only", help="run one scenario by alert id")
    e.add_argument("-v", "--verbose", action="store_true")
    sub.add_parser("check", help="test the Hugging Face connection")
    args = p.parse_args()
    settings = load_settings()
    {"list": cmd_list, "triage": cmd_triage, "eval": cmd_eval, "check": cmd_check}[args.cmd](args, settings)


if __name__ == "__main__":
    main()
