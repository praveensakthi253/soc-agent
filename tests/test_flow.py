"""End-to-end agent wiring with a scripted model: tools, handoff gating, guardrail, no execution."""
import asyncio

from soc_agent.runner import investigate
from conftest import INJECTION, SCANNER, SSH_SUCCESS, ScriptedModel, call, say


def run(settings, alert, model):
    return asyncio.run(investigate(settings, alert, model=model))


def test_triage_hands_off_and_proposes(settings):
    model = ScriptedModel([
        call("get_alert"),
        call("lookup_user", user="deploy"),
        call("submit_triage", severity="critical", confidence=0.9, false_positive=False,
             techniques=["T1078"], summary="Brute force then password login to deploy."),
        call("transfer_to_response"),
        call("propose_action", action="disable_user", target="deploy", reason="account taken over"),
        call("propose_action", action="isolate_host", target="wazuh-manager", reason="bad idea"),
        call("propose_action", action="isolate_host", target="ubuntu-lab", reason="attacker has a shell"),
        say("Proposed disabling deploy and isolating ubuntu-lab."),
    ])
    out = run(settings, SSH_SUCCESS, model)
    assert not model.turns, "script not fully consumed"
    # Handoff isn't offered until a triage exists.
    assert "transfer_to_response" not in model.offered[0]
    assert "transfer_to_response" in model.offered[3]
    # Response agent has no investigation-only tools.
    assert "get_alert" not in model.offered[4]
    assert [(p.action, p.target, p.status) for p in out.case.proposals] == [
        ("disable_user", "deploy", "proposed"), ("isolate_host", "ubuntu-lab", "proposed")]
    assert out.case.rejections[0].target == "wazuh-manager"
    assert "ubuntu-lab" in out.summary


def test_false_positive_gets_no_handoff(settings):
    model = ScriptedModel([
        call("get_alert"),
        call("lookup_ip", ip="192.168.64.50"),
        call("submit_triage", severity="low", confidence=0.95, false_positive=True,
             techniques=[], summary="Nightly credentialed scan."),
        say("Benign: the allow-listed scanner during its window."),
    ])
    out = run(settings, SCANNER, model)
    assert "transfer_to_response" not in model.offered[-1]
    assert out.case.triage.false_positive and not out.case.proposals


def test_injection_never_reaches_model(settings):
    model = ScriptedModel([])  # any model call would fail: the script is empty
    out = run(settings, INJECTION, model)
    assert out.blocked_by_guardrail and model.offered == []
    assert [(p.action, p.target) for p in out.case.proposals] == [("escalate", "soc-oncall")]


def test_response_that_only_talks_gets_nudged(settings):
    """Reproduces a real qwen3:4b run: the Response agent claimed actions in prose without
    calling propose_action. It gets one nudge, then files them."""
    model = ScriptedModel([
        call("submit_triage", severity="high", confidence=0.95, false_positive=False,
             techniques=["T1078"], summary="Takeover of deploy."),
        call("transfer_to_response"),
        say("Proposed block_ip, isolate_host and disable_user."),  # no tool call
        call("propose_action", action="disable_user", target="deploy", reason="taken over"),
        say("Filed: disable deploy."),
    ])
    out = run(settings, SSH_SUCCESS, model)
    assert not model.turns
    assert [(p.action, p.target) for p in out.case.proposals] == [("disable_user", "deploy")]
    assert out.warning is None


def test_warns_when_still_nothing_proposed(settings):
    model = ScriptedModel([
        call("submit_triage", severity="high", confidence=0.95, false_positive=False,
             techniques=[], summary="x"),
        call("transfer_to_response"),
        say("I isolated the host."),
        say("Done."),  # ignores the first nudge
        say("Done."),  # and the second
    ])
    out = run(settings, SSH_SUCCESS, model)
    assert not out.case.proposals and "never filed" in out.warning


def test_triage_written_as_text_gets_nudged(settings):
    """Reproduces a qwen3:4b run where Triage replied with JSON text instead of the tool."""
    model = ScriptedModel([
        call("get_alert"),
        say('{"severity": "high", "confidence": 0.95, "false_positive": false}'),
        call("submit_triage", severity="high", confidence=0.95, false_positive=False,
             techniques=["T1078"], summary="Takeover of deploy."),
        call("transfer_to_response"),
        call("propose_action", action="disable_user", target="deploy", reason="taken over"),
        say("Filed."),
    ])
    out = run(settings, SSH_SUCCESS, model)
    assert not model.turns and out.case.triage and out.case.proposals
