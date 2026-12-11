import json
from dataclasses import replace

import pytest
from agents.items import ModelResponse
from agents.models.interface import Model
from agents.usage import Usage
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

from soc_agent.case import Case
from soc_agent.config import Settings
from soc_agent.intel import Intel
from soc_agent.sources import JsonAlertSource

SSH_BRUTE, SSH_SUCCESS, ENC_PS, LSASS, SCANNER, SUDOERS, INJECTION = (
    "1765350000.1001", "1765350100.1002", "1765350200.1003", "1765350300.1004",
    "1765350400.1005", "1765350500.1006", "1765350600.1007")


@pytest.fixture(autouse=True)
def _isolated_logs(tmp_path, monkeypatch):
    """Keep test traces and action logs out of the real logs/ folder."""
    monkeypatch.setattr("soc_agent.config.LOG_DIR", tmp_path / "logs")


@pytest.fixture
def settings(tmp_path):
    return Settings(provider="test", api_key="test", model="scripted", base_url="http://unused",
                    protected_hosts=frozenset({"wazuh-manager", "dc01"}), min_confidence=0.7)


@pytest.fixture
def make_case(settings):
    def _make(alert_id, **kw):
        s = replace(settings, **kw) if kw else settings
        src = JsonAlertSource(s.alerts_path)
        return Case(alert=src.get(alert_id), source=src, intel=Intel(s.intel_path), settings=s)
    return _make


def call(name, **args):
    return ("call", name, args)


def say(text):
    return ("say", text)


class ScriptedModel(Model):
    """Plays back a fixed list of turns so the agent wiring can be tested without a real model.
    Records the tool names offered on each turn."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.offered: list[list[str]] = []
        self._n = 0

    async def get_response(self, system_instructions, input, model_settings, tools, output_schema,
                           handoffs, tracing, **kw):
        self.offered.append([t.name for t in tools] + [h.tool_name for h in handoffs])
        kind, *rest = self.turns.pop(0)
        self._n += 1
        if kind == "call":
            name, args = rest
            item = ResponseFunctionToolCall(id=f"fc_{self._n}", call_id=f"call_{self._n}", name=name,
                                            arguments=json.dumps(args), type="function_call")
        else:
            item = ResponseOutputMessage(id=f"msg_{self._n}", role="assistant", status="completed",
                                         type="message", content=[ResponseOutputText(
                                             text=rest[0], type="output_text", annotations=[])])
        return ModelResponse(output=[item], usage=Usage(), response_id=None)

    def stream_response(self, *a, **kw):
        raise NotImplementedError
