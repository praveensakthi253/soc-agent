"""Where alerts come from. Swap JsonAlertSource for a Wazuh indexer source when the lab is running."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol


class AlertSource(Protocol):
    def list_alerts(self) -> list[dict]: ...
    def get(self, alert_id: str) -> dict | None: ...


class JsonAlertSource:
    """Reads Wazuh-format alerts (the shape of /var/ossec/logs/alerts/alerts.json) from a file."""

    def __init__(self, path: Path):
        self._alerts: list[dict] = json.loads(Path(path).read_text())

    def list_alerts(self) -> list[dict]:
        return list(self._alerts)

    def get(self, alert_id: str) -> dict | None:
        return next((a for a in self._alerts if a["id"] == alert_id), None)


def alert_entities(alert: dict) -> dict[str, set[str]]:
    """Hosts, IPs and users that appear in an alert. Response actions may only target these."""
    data = alert.get("data", {})
    ev = data.get("win", {}).get("eventdata", {})
    audit = data.get("audit", {})
    ips = {data.get("srcip")}
    users = {data.get("srcuser"), data.get("dstuser"), audit.get("auid"),
             ev.get("user"), ev.get("targetUserName")}
    users = {u.split("\\")[-1].lower() for u in users if u}
    return {
        "hosts": {alert.get("agent", {}).get("name")} - {None},
        "ips": ips - {None},
        "users": users,
    }


def related_alerts(source: AlertSource, alert: dict) -> list[dict]:
    """Other alerts that share a host, source IP or user with this one."""
    mine = alert_entities(alert)
    out = []
    for other in source.list_alerts():
        if other["id"] == alert["id"]:
            continue
        theirs = alert_entities(other)
        shared = {k: sorted(mine[k] & theirs[k]) for k in mine if mine[k] & theirs[k]}
        if shared:
            out.append({
                "id": other["id"],
                "timestamp": other["timestamp"],
                "rule": other["rule"]["id"],
                "description": other["rule"]["description"],
                "shared": shared,
            })
    return out
