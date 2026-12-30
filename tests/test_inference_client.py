"""Provider translation and structured response safety tests; no network."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from pydantic import BaseModel, ValidationError

from anvil.inference.client import (
    InferenceClient,
    InferenceError,
    parse_json_object,
    validate_items,
)


class _OpenAIClient:
    calls = []

    def __init__(self, **kwargs):
        self.init = kwargs
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        type(self).calls.append(kwargs)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"decisions":[]}'))],
            usage=SimpleNamespace(prompt_tokens=12, completion_tokens=4),
        )


def test_glm_uses_openai_compatible_request(monkeypatch):
    module = SimpleNamespace(OpenAI=_OpenAIClient)
    monkeypatch.setitem(__import__("sys").modules, "openai", module)
    client = InferenceClient(provider="glm", api_key="test-key")
    result = client.messages.create(
        max_tokens=123,
        thinking={"type": "adaptive"},
        output_config={"effort": "high"},
        system=[{"type": "text", "text": "Defensive evidence analysis", "cache_control": {"type": "ephemeral"}}],
        messages=[{"role": "user", "content": "finding evidence"}],
    )
    request = _OpenAIClient.calls[-1]
    assert request["model"] == "glm-5.4"
    assert request["max_tokens"] == 123
    assert request["extra_body"] == {"thinking": {"type": "enabled"}}
    assert "output_config" not in request
    assert request["messages"][0]["role"] == "system"
    assert "cache_control" not in json.dumps(request["messages"])
    assert result.usage["input_tokens"] == 12
    assert result.usage["output_tokens"] == 4


def test_mistral_uses_openai_compatible_request(monkeypatch):
    module = SimpleNamespace(OpenAI=_OpenAIClient)
    monkeypatch.setitem(__import__("sys").modules, "openai", module)
    client = InferenceClient(provider="mistral", api_key="test-key")
    assert client._base_url == "https://api.mistral.ai/v1"
    result = client.messages.create(
        max_tokens=321,
        thinking={"type": "adaptive"},
        system=[{"type": "text", "text": "Defensive evidence analysis", "cache_control": {"type": "ephemeral"}}],
        messages=[{"role": "user", "content": "finding evidence"}],
    )
    request = _OpenAIClient.calls[-1]
    assert request["model"] == "mistral-large-latest"
    assert request["max_tokens"] == 321
    assert "extra_body" not in request
    assert "thinking" not in json.dumps(request)
    assert request["messages"][0]["role"] == "system"
    assert "cache_control" not in json.dumps(request["messages"])
    assert result.usage["input_tokens"] == 12
    assert result.usage["output_tokens"] == 4


def test_mistral_block_list_content_is_parsed(monkeypatch):
    # mistral-large returns content as typed blocks (thinking + text), not a string.
    class _BlockClient(_OpenAIClient):
        def create(self, **kwargs):
            type(self).calls.append(kwargs)
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=[
                    {"type": "thinking", "thinking": [{"type": "text", "text": "hmm"}]},
                    {"type": "text", "text": '{"decisions":[]}'},
                ]))],
                usage=SimpleNamespace(prompt_tokens=3, completion_tokens=1),
            )

    monkeypatch.setitem(__import__("sys").modules, "openai", SimpleNamespace(OpenAI=_BlockClient))
    client = InferenceClient(provider="mistral", api_key="test-key")
    result = client.messages.create(system="s", messages=[{"role": "user", "content": "x"}])
    assert result.data == {"decisions": []}


def test_mistral_key_selects_mistral(monkeypatch):
    monkeypatch.setenv("MISTRAL_API_KEY", "test-key")
    monkeypatch.setenv("ZAI_API_KEY", "glm-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "legacy-key")
    client = InferenceClient()
    assert client.provider == "mistral"
    assert client.online
    assert client.label == "Mistral (mistral-large-latest)"


def test_zai_key_selects_glm(monkeypatch):
    monkeypatch.setenv("ZAI_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "legacy-key")
    client = InferenceClient()
    assert client.provider == "glm"
    assert client.online
    assert client.label == "GLM (glm-5.4)"


def test_offline_and_provider_validation(monkeypatch):
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.delenv("ZAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    client = InferenceClient()
    assert client.provider == "mistral"
    assert not client.online
    assert not InferenceClient(provider="glm").online
    with pytest.raises(ValueError):
        InferenceClient(provider="unknown")


def test_json_object_rejects_prose_and_arrays():
    assert parse_json_object('```json\n{"decisions": []}\n```') == {"decisions": []}
    for value in ("I cannot help", "[]", ""):
        with pytest.raises(InferenceError):
            parse_json_object(value)


def test_json_object_rescues_prose_wrapped_block():
    assert parse_json_object('Here you go:\n{"decisions": []}\nHope that helps!') == {"decisions": []}
    assert parse_json_object('{"decisions": []} trailing text') == {"decisions": []}


class _Item(BaseModel):
    finding_id: str
    status: str


@pytest.mark.parametrize("payload", [
    {"decisions": [{"finding_id": "unseen", "status": "confirmed"}]},
    {"decisions": [{"finding_id": "seen", "status": "confirmed"}, {"finding_id": "seen", "status": "confirmed"}]},
    {"decisions": [{"finding_id": "seen"}]},
])
def test_invalid_or_adversarial_decisions_are_rejected(payload):
    with pytest.raises((InferenceError, ValidationError)):
        validate_items(payload, "decisions", _Item, {"seen"})
