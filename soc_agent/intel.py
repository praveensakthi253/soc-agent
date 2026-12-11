"""Enrichment lookups. Backed by a JSON file now; replace with AbuseIPDB / CMDB / directory calls later."""
from __future__ import annotations

import json
from pathlib import Path


class Intel:
    def __init__(self, path: Path):
        self._db = json.loads(Path(path).read_text())

    def ip(self, ip: str) -> dict:
        return self._db["ips"].get(ip, {"reputation": "unknown", "score": None, "tags": []})

    def host(self, name: str) -> dict:
        return self._db["hosts"].get(name, {"role": "unknown host", "criticality": "unknown"})

    def user(self, name: str) -> dict:
        name = name.split("\\")[-1].lower()
        return self._db["users"].get(name, {"status": "unknown user"})
