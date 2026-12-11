from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
LOG_DIR = ROOT / "logs"


@dataclass(frozen=True)
class Settings:
    provider: str
    api_key: str | None
    model: str
    base_url: str
    protected_hosts: frozenset[str] = field(default_factory=frozenset)
    min_confidence: float = 0.7
    think: bool = True
    alerts_path: Path = DATA_DIR / "alerts" / "sample_alerts.json"
    intel_path: Path = DATA_DIR / "intel.json"


def load_settings() -> Settings:
    load_dotenv(ROOT / ".env")
    hosts = os.getenv("PROTECTED_HOSTS", "wazuh-manager,dc01")
    provider = os.getenv("PROVIDER", "hf").strip().lower()
    if provider == "ollama":
        # Ollama serves an OpenAI-compatible API locally; the key is ignored but must be non-empty.
        api_key = "ollama"
        model = os.getenv("OLLAMA_MODEL", "soc-qwen3")
        base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
    elif provider == "hf":
        api_key = os.getenv("HF_TOKEN") or None
        model = os.getenv("HF_MODEL", "Qwen/Qwen3.8-27B")
        base_url = os.getenv("HF_BASE_URL", "https://router.huggingface.co/v1")
    else:
        raise SystemExit(f"PROVIDER must be 'hf' or 'ollama', not '{provider}'")
    return Settings(
        provider=provider,
        api_key=api_key,
        model=model,
        base_url=base_url,
        protected_hosts=frozenset(h.strip() for h in hosts.split(",") if h.strip()),
        min_confidence=float(os.getenv("MIN_CONFIDENCE", "0.7")),
        # Qwen3 reasons at length before every step; off is much faster on a laptop.
        think=os.getenv("THINK", "true" if provider == "hf" else "false").lower() in ("1", "true", "yes"),
    )
