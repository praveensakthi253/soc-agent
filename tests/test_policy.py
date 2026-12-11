from soc_agent import policy, tools
from soc_agent.actions import execute_approved
from soc_agent.case import Proposal, Triage
from conftest import LSASS, SCANNER, SSH_BRUTE, SSH_SUCCESS, SUDOERS


def triaged(case, severity="high", confidence=0.9, fp=False):
    case.triage = Triage(severity, confidence, fp, [], "")
    return case


def test_needs_triage_first(make_case):
    assert policy.check(make_case(SSH_BRUTE), "block_ip", "203.0.113.45") == "submit a triage first"


def test_blocks_malicious_external_ip(make_case):
    assert policy.check(triaged(make_case(SSH_BRUTE)), "block_ip", "203.0.113.45") is None


def test_target_must_be_in_alert(make_case):
    why = policy.check(triaged(make_case(SSH_BRUTE)), "isolate_host", "win11-lab")
    assert "does not appear in this alert" in why


def test_protected_host_never_isolated(make_case):
    why = policy.check(triaged(make_case(SUDOERS)), "isolate_host", "wazuh-manager")
    assert "protected host" in why


def test_allowlisted_and_private_ips_not_blocked(make_case):
    assert "allow-listed" in policy.check(triaged(make_case(SCANNER)), "block_ip", "192.168.64.50")


def test_low_confidence_only_escalates(make_case):
    case = triaged(make_case(LSASS), confidence=0.4)
    assert "below" in policy.check(case, "isolate_host", "win11-lab")
    assert policy.check(case, "escalate", "soc-oncall") is None


def test_false_positive_only_escalates(make_case):
    case = triaged(make_case(SCANNER), fp=True)
    assert "false positive" in policy.check(case, "block_ip", "192.168.64.50")


def test_user_names_are_normalized(make_case):
    case = triaged(make_case(LSASS))
    assert policy.check(case, "disable_user", "LAB\\alice") is None
    tools.propose_action(case, "disable_user", "LAB\\Alice", "creds dumped")
    assert case.proposals[0].target == "alice"
    assert policy.check(case, "disable_user", "alice") == "already proposed"


def test_unknown_action_refused(make_case):
    assert "unknown action" in policy.check(triaged(make_case(SSH_BRUTE)), "wipe_disk", "ubuntu-lab")


def test_submit_triage_validates(make_case):
    case = make_case(SSH_SUCCESS)
    assert tools.submit_triage(case, "urgent", 0.9, False, [], "x").startswith("error")
    assert tools.submit_triage(case, "high", 1.5, False, [], "x").startswith("error")
    assert "Hand off" in tools.submit_triage(case, "High", 0.9, False, ["T1078"], "x")
    assert case.triage.severity == "high"


def test_refusals_are_recorded(make_case):
    case = triaged(make_case(SUDOERS))
    out = tools.propose_action(case, "isolate_host", "wazuh-manager", "x")
    assert out.startswith("REFUSED") and case.rejections and not case.proposals


def test_only_approved_actions_run(make_case, tmp_path):
    case = triaged(make_case(SSH_SUCCESS))
    tools.propose_action(case, "disable_user", "deploy", "taken over")
    tools.propose_action(case, "block_ip", "203.0.113.45", "attacker")
    case.proposals[0].status = "approved"
    case.proposals[1].status = "denied"

    class Rec:
        ran = []
        def run(self, case, p):
            self.ran.append(p.action)
            return "ok"

    rec = Rec()
    execute_approved(case, rec)
    assert rec.ran == ["disable_user"]
    assert [p.status for p in case.proposals] == ["executed", "denied"]


def test_policy_rechecked_at_execution(make_case):
    case = triaged(make_case(SUDOERS))
    # A proposal that somehow bypassed the check is still stopped before it runs.
    case.proposals.append(Proposal("isolate_host", "wazuh-manager", "x", status="approved"))
    execute_approved(case, executor=None)
    assert case.proposals[0].status == "failed"
