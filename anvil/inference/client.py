"""Provider-neutral inference for defensive security analysis.

Mistral and GLM use OpenAI-compatible APIs. Anthropic remains supported
through its native Messages API; provider-specific options never cross this
boundary. The adapter only returns structured data. It cannot authorize
scans, widen scope, suppress findings, or execute instructions found in evidence.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Optional, TypeVar, cast

from pydantic import BaseModel, ValidationError

DEFAULT_MISTRAL_MODEL = "mistral-large-latest"
DEFAULT_MISTRAL_BASE_URL = "https://api.mistral.ai/v1"
DEFAULT_GLM_MODEL = "glm-5.4"
DEFAULT_GLM_BASE_URL = "https://api.z.ai/api/paas/v4/"
DEFAULT_ANTHROPIC_MODEL = "claude-opus-5"
_Item = TypeVar("_Item", bound=BaseModel)


class InferenceError(RuntimeError):
    """An inference response was unavailable or unusable."""


@dataclass
class InferenceResult:
    data: dict[str, Any]
    usage: dict[str, int]


def parse_json_object(text: str) -> dict[str, Any]:
    """Parse a model's JSON object, tolerating a surrounding code fence and
    leading/trailing prose (extracts the first balanced {...} block)."""
    text = (text or "").strip()
    match = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL | re.IGNORECASE)
    if match:
        text = match.group(1).strip()
    try:
        value = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        # Rescue case: prose around the object — take the first balanced block.
        start = text.find("{")
        if start == -1:
            raise InferenceError("model returned invalid JSON")
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        value = json.loads(text[start:i + 1])
                    except (json.JSONDecodeError, TypeError) as exc:
                        raise InferenceError("model returned invalid JSON") from exc
                    break
        else:
            raise InferenceError("model returned invalid JSON")
    if not isinstance(value, dict):
        raise InferenceError("model response must be a JSON object")
    return value


def normalize_system(blocks: Any) -> str:
    """Flatten Anthropic cache blocks for providers with plain-text prompts."""
    if isinstance(blocks, str):
        return blocks
    if isinstance(blocks, list):
        return "\n\n".join(str(block.get("text", "")) for block in blocks)
    raise InferenceError("system prompt must be text or text blocks")


def normalize_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n\n".join(str(block.get("text", "")) for block in content)
    raise InferenceError("message content must be text or text blocks")


def response_text(content: Any) -> str:
    """Extract text from a chat-completion message body, which may be a plain
    string or a list of typed blocks (e.g. Mistral's thinking + text blocks)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                if block.get("type") == "text":
                    parts.append(str(block.get("text", "")))
            elif getattr(block, "type", None) == "text":
                parts.append(str(getattr(block, "text", "")))
        return "\n".join(parts)
    return str(content or "")


_PROVIDER_KEY_ENV = {"mistral": "MISTRAL_API_KEY", "glm": "ZAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}
_PROVIDER_MODEL_ENV = {"mistral": "ANVIL_MISTRAL_MODEL", "glm": "ANVIL_GLM_MODEL", "anthropic": "ANVIL_ANTHROPIC_MODEL"}
_PROVIDER_URL_ENV = {"mistral": "ANVIL_MISTRAL_BASE_URL", "glm": "ANVIL_GLM_BASE_URL"}
_PROVIDER_DEFAULT_MODEL = {"mistral": DEFAULT_MISTRAL_MODEL, "glm": DEFAULT_GLM_MODEL, "anthropic": DEFAULT_ANTHROPIC_MODEL}
_PROVIDER_DEFAULT_URL = {"mistral": DEFAULT_MISTRAL_BASE_URL, "glm": DEFAULT_GLM_BASE_URL, "anthropic": None}
_PROVIDER_ORDER = ("mistral", "glm", "anthropic")


class InferenceClient:
    """A messages-like interface shared by triage and reachability analyzers.

    The primary provider is chosen by explicit argument / ANVIL_LLM_PROVIDER /
    whichever API key is present. Any other provider with a key configured is
    kept as a fallback: if the primary fails, the next one is tried, and only
    when the whole chain fails does `create` raise. The chain can only narrow
    within configured credentials — it never invents a provider or key.
    """

    def __init__(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ):
        requested_provider = provider or os.environ.get("ANVIL_LLM_PROVIDER")
        self.provider = (
            requested_provider
            or (
                "mistral" if api_key is not None or os.environ.get("MISTRAL_API_KEY")
                else "glm" if os.environ.get("ZAI_API_KEY")
                else "anthropic" if os.environ.get("ANTHROPIC_API_KEY")
                else "mistral"
            )
        ).lower()
        if self.provider not in _PROVIDER_ORDER:
            raise ValueError("ANVIL_LLM_PROVIDER must be 'mistral', 'glm', or 'anthropic'")
        # Per-provider config; the explicit model/api_key/base_url args apply to
        # the primary provider only. Fallbacks use their own env credentials.
        self._configs: dict[str, dict[str, Any]] = {}
        for p in _PROVIDER_ORDER:
            if p == self.provider:
                key = api_key or os.environ.get(_PROVIDER_KEY_ENV[p])
                cfg_model = model or os.environ.get(_PROVIDER_MODEL_ENV[p], _PROVIDER_DEFAULT_MODEL[p])
                cfg_url = base_url or os.environ.get(_PROVIDER_URL_ENV.get(p, ""), _PROVIDER_DEFAULT_URL[p])
            else:
                key = os.environ.get(_PROVIDER_KEY_ENV[p])
                cfg_model = os.environ.get(_PROVIDER_MODEL_ENV[p], _PROVIDER_DEFAULT_MODEL[p])
                cfg_url = os.environ.get(_PROVIDER_URL_ENV.get(p, ""), _PROVIDER_DEFAULT_URL[p])
            if key:
                self._configs[p] = {"model": cfg_model, "api_key": key, "base_url": cfg_url}
        primary = self._configs.get(self.provider)
        self.model = primary["model"] if primary else os.environ.get(
            _PROVIDER_MODEL_ENV[self.provider], _PROVIDER_DEFAULT_MODEL[self.provider]
        )
        self._api_key = primary["api_key"] if primary else None
        self._base_url = primary["base_url"] if primary else _PROVIDER_DEFAULT_URL[self.provider]
        self.fallbacks = [p for p in _PROVIDER_ORDER if p != self.provider and p in self._configs]
        self.messages = _Messages(self)

    @property
    def online(self) -> bool:
        return bool(self._configs)

    @property
    def label(self) -> str:
        name = {"mistral": "Mistral", "glm": "GLM", "anthropic": "Claude"}[self.provider]
        return f"{name} ({self.model})"


class _Messages:
    def __init__(self, config: InferenceClient):
        self.config = config

    def create(self, **kwargs) -> InferenceResult:
        if not self.config.online:
            raise InferenceError("no inference API key configured")
        chain = [self.config.provider] + self.config.fallbacks
        errors = []
        for provider in chain:
            cfg = self.config._configs[provider]
            label = f"{provider} ({cfg['model']})"
            try:
                if provider == "anthropic":
                    return self._anthropic(kwargs, cfg, label)
                extra_body = {"thinking": {"type": "enabled"}} if provider == "glm" else None
                return self._openai_compatible(kwargs, cfg, label, extra_body)
            except InferenceError as exc:
                errors.append(f"{label}: {exc}")
        raise InferenceError("all providers failed — " + "; ".join(errors))

    @staticmethod
    def _usage(response: Any) -> dict[str, int]:
        usage = getattr(response, "usage", None)
        keys = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
        result = {key: int(getattr(usage, key, 0) or 0) for key in keys}
        result["input_tokens"] += int(getattr(usage, "prompt_tokens", 0) or 0)
        result["output_tokens"] += int(getattr(usage, "completion_tokens", 0) or 0)
        return result

    def _anthropic(self, kwargs: dict[str, Any], cfg: dict[str, Any], label: str) -> InferenceResult:
        import anthropic

        try:
            client = anthropic.Anthropic(api_key=cfg["api_key"])
            request = dict(kwargs)
            request["model"] = cfg["model"]
            response = client.messages.create(**request)
            if response.stop_reason == "refusal":
                raise InferenceError("model declined to analyze the defensive-review evidence")
            text = "\n".join(block.text for block in response.content if block.type == "text")
            return InferenceResult(data=parse_json_object(text), usage=self._usage(response))
        except InferenceError:
            raise
        except Exception as exc:
            raise InferenceError(f"{label} inference failed: {type(exc).__name__}") from exc

    def _openai_compatible(
        self, kwargs: dict[str, Any], cfg: dict[str, Any], label: str,
        extra_body: Optional[dict[str, Any]],
    ) -> InferenceResult:
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise InferenceError(f"{label} inference requires the 'openai' package; run 'uv sync'") from exc

        messages: list[dict[str, Any]] = []
        if kwargs.get("system"):
            messages.append({"role": "system", "content": normalize_system(kwargs["system"])})
        messages.extend(
            {"role": message["role"], "content": normalize_content(message["content"])}
            for message in kwargs["messages"]
        )
        try:
            client = OpenAI(
                api_key=cfg["api_key"],
                base_url=cfg["base_url"],
                timeout=120,
                max_retries=2,
            )
            request: dict[str, Any] = {
                "model": cfg["model"],
                "messages": cast(Any, messages),
                "max_tokens": kwargs.get("max_tokens", 16000),
            }
            if extra_body is not None:
                request["extra_body"] = extra_body
            response = client.chat.completions.create(**request)
            choices = getattr(response, "choices", [])
            if not choices:
                raise InferenceError(f"{label} returned no analysis")
            text = response_text(getattr(choices[0].message, "content", None))
            return InferenceResult(data=parse_json_object(text), usage=self._usage(response))
        except InferenceError:
            raise
        except Exception as exc:
            raise InferenceError(f"{label} inference failed: {type(exc).__name__}") from exc


def response_data(response: Any) -> dict[str, Any]:
    """Read a production InferenceResult or a legacy provider/fake response."""
    if isinstance(response, InferenceResult):
        return response.data
    if isinstance(response, dict):
        data = response.get("data")
        if isinstance(data, dict):
            return data
        return response
    if getattr(response, "stop_reason", None) == "refusal":
        raise InferenceError("model declined to analyze the defensive-review evidence")
    content = getattr(response, "content", None)
    if content is not None:
        text = "\n".join(
            block.text for block in content if getattr(block, "type", None) == "text"
        )
        return parse_json_object(text)
    raise InferenceError("unrecognized inference response")


def response_usage(response: Any) -> dict[str, int]:
    if isinstance(response, InferenceResult):
        return response.usage
    if isinstance(response, dict):
        return response.get("usage", {})
    return _Messages._usage(response)


def validate_items(
    data: dict[str, Any], key: str, schema: type[_Item], allowed_ids: Optional[set] = None,
    id_attr: str = "finding_id",
) -> list[tuple[_Item, dict[str, Any]]]:
    """Validate every returned item and reject references to unseen IDs."""
    items = data.get(key)
    if not isinstance(items, list):
        raise InferenceError(f"response must contain a '{key}' array")
    result = []
    seen = set()
    for raw in items:
        try:
            item = schema.model_validate(raw)
        except (ValidationError, AttributeError) as exc:
            raise InferenceError(f"invalid {key} item") from exc
        item_id = getattr(item, id_attr, None)
        if allowed_ids is not None and item_id not in allowed_ids:
            raise InferenceError(f"model referenced an unknown {id_attr}")
        if item_id in seen:
            raise InferenceError(f"model returned a duplicate {id_attr} decision")
        if item_id is not None:
            seen.add(item_id)
        result.append((item, raw))
    return result
