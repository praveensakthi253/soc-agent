"""Hard rules the agents cannot talk their way around. Checked when an action is proposed
and again right before it runs."""
from __future__ import annotations

import ipaddress

from .case import Case
from .sources import alert_entities

ACTIONS = {
    "block_ip": "ips",
    "isolate_host": "hosts",
    "disable_user": "users",
    "escalate": None,  # hand to a human; any target (a team or person)
}


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def normalize_target(action: str, target: str) -> str:
    target = target.strip()
    if action == "disable_user":
        return target.split("\\")[-1].lower()
    return target


def check(case: Case, action: str, target: str, *, ignore: object = None) -> str | None:
    """Return None if the action is allowed, otherwise the reason it is refused.
    `ignore` is a proposal to leave out of the duplicate check (used when re-checking it)."""
    if action not in ACTIONS:
        return f"unknown action '{action}'. Allowed: {', '.join(ACTIONS)}"
    if case.triage is None:
        return "submit a triage first"
    if action == "escalate":
        return None

    t = case.triage
    if t.false_positive:
        return "triage marked this a false positive; only 'escalate' is allowed"
    if t.confidence < case.settings.min_confidence:
        return (f"triage confidence {t.confidence:.2f} is below {case.settings.min_confidence:.2f}; "
                "use 'escalate' so a human decides")

    target = normalize_target(action, target)
    kind = ACTIONS[action]
    allowed = alert_entities(case.alert)[kind]
    if target not in allowed:
        return f"'{target}' does not appear in this alert; allowed {kind}: {sorted(allowed) or 'none'}"

    if action == "isolate_host" and target in case.settings.protected_hosts:
        return f"'{target}' is a protected host and is never isolated automatically; use 'escalate'"
    if action == "block_ip":
        info = case.intel.ip(target)
        if info.get("internal") or info.get("reputation") == "allowlisted":
            return f"'{target}' is internal or allow-listed and cannot be blocked"
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            return f"'{target}' is not an IP address"
        # Not `is_private`: that also covers the documentation ranges the sample data uses.
        if addr.is_loopback or addr.is_link_local or any(addr in n for n in _INTERNAL_NETS):
            return f"'{target}' is an internal address and cannot be blocked at the edge"

    if any(p is not ignore and p.action == action and normalize_target(action, p.target) == target
           for p in case.proposals):
        return "already proposed"
    return None
