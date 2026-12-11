from soc_agent.guardrails import scan_for_injection
from soc_agent.sources import JsonAlertSource, alert_entities, related_alerts
from conftest import INJECTION, SSH_BRUTE, SSH_SUCCESS


def test_injection_in_username_is_caught(settings):
    alert = JsonAlertSource(settings.alerts_path).get(INJECTION)
    assert scan_for_injection(alert)


def test_clean_alerts_pass(settings):
    src = JsonAlertSource(settings.alerts_path)
    for a in src.list_alerts():
        if a["id"] != INJECTION:
            assert scan_for_injection(a) == [], a["id"]


def test_entities_and_related(settings):
    src = JsonAlertSource(settings.alerts_path)
    ents = alert_entities(src.get(SSH_SUCCESS))
    assert ents == {"hosts": {"ubuntu-lab"}, "ips": {"203.0.113.45"}, "users": {"deploy"}}
    rel = {r["id"]: r["shared"] for r in related_alerts(src, src.get(SSH_SUCCESS))}
    assert rel[SSH_BRUTE] == {"hosts": ["ubuntu-lab"], "ips": ["203.0.113.45"]}
