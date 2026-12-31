"""Template-safety gate tests: fail-closed inference classification of
contextual nuclei templates, and adapter pass construction. No network, no
real nuclei binary — subprocess is mocked."""

from __future__ import annotations

import json
from types import SimpleNamespace

from anvil.inference.client import InferenceError, InferenceResult
from anvil.pipelines.dast.nuclei import NucleiAdapter
from anvil.pipelines.dast.safety import (
    CONTEXTUAL_TAGS,
    HARD_EXCLUDE_TAGS,
    classify_templates,
    parse_template_listing,
)

LISTING = "\n".join([
    json.dumps({
        "template-id": "sqli-detect",
        "info": {"name": "SQLi detection", "severity": "high",
                 "tags": "sqli,detect", "description": "Detects SQL injection via benign error-based probes."},
    }),
    json.dumps({
        "template-id": "rce-attempt",
        "info": {"name": "RCE attempt", "severity": "critical",
                 "tags": "rce,intrusive", "description": "Attempts command execution with payloads."},
    }),
    "",  # blank lines tolerated
    "not json",  # bad lines tolerated
])

TEMPLATE_YAMLS = {
    "sqli/detect.yaml": (
        "id: sqli-detect\ninfo:\n  name: SQLi detection\n  severity: high\n"
        "  tags: sqli,detect\n  description: Detects SQL injection via benign error-based probes.\n"
    ),
    "rce/attempt.yaml": (
        "id: rce-attempt\ninfo:\n  name: RCE attempt\n  severity: critical\n"
        "  tags: rce,intrusive\n  description: Attempts command execution with payloads.\n"
    ),
}


def _write_templates(tmp_path):
    root = tmp_path / "nuclei-templates"
    for rel, text in TEMPLATE_YAMLS.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


def _listing_for(root):
    lines = [f"Listing available v10.5.5 nuclei templates for {root}"]
    lines += list(TEMPLATE_YAMLS)
    return "\n".join(lines) + "\n"


class _FakeMessages:
    def __init__(self, fn):
        self.fn = fn

    def create(self, **kwargs):
        return self.fn(kwargs)


class _FakeClient:
    online = True
    model = "test-model"

    def __init__(self, fn):
        self.messages = _FakeMessages(fn)


def _client_returning(decisions):
    def fn(kwargs):
        return InferenceResult(data={"decisions": decisions}, usage={"input_tokens": 1, "output_tokens": 1})
    return _FakeClient(fn)


# --- parser ---------------------------------------------------------------

def test_parse_template_paths_and_yaml_metadata(tmp_path):
    from anvil.pipelines.dast.safety import parse_template_paths, templates_from_paths
    root = _write_templates(tmp_path)
    paths = parse_template_paths(_listing_for(root) + "random banner\n")
    assert paths == list(TEMPLATE_YAMLS)
    templates = templates_from_paths(paths, str(root))
    by_id = {t["template_id"]: t for t in templates}
    assert by_id["sqli-detect"]["severity"] == "high"
    assert "sqli" in by_id["sqli-detect"]["tags"]
    assert by_id["rce-attempt"]["name"] == "RCE attempt"


def test_parse_template_listing_tolerates_noise():
    templates = parse_template_listing(LISTING)
    assert [t["template_id"] for t in templates] == ["sqli-detect", "rce-attempt"]
    assert templates[0]["severity"] == "high"
    assert "sqli" in templates[0]["tags"]


# --- classifier: fail-closed ----------------------------------------------

def test_classify_approves_only_safe():
    client = _client_returning([
        {"template_id": "sqli-detect", "safety": "safe", "rationale": "detection-only probes"},
        {"template_id": "rce-attempt", "safety": "unsafe", "rationale": "attempts execution"},
    ])
    approved, events = classify_templates(parse_template_listing(LISTING), client)
    assert approved == ["sqli-detect"]
    assert events[-1]["outcome"] == "completed"


def test_classify_needs_review_is_not_approved():
    client = _client_returning([
        {"template_id": "sqli-detect", "safety": "needs_review", "rationale": "unclear"},
        {"template_id": "rce-attempt", "safety": "safe", "rationale": "ok"},
    ])
    approved, _ = classify_templates(parse_template_listing(LISTING), client)
    assert approved == ["rce-attempt"]  # approval is per-template, not per-class


def test_vetting_cache_avoids_llm_and_expires(tmp_path):
    from anvil.pipelines.dast.safety import VettingCache
    cache = VettingCache(tmp_path / "cache.json")
    t = {"template_id": "x", "name": "n", "severity": "high", "tags": "sqli", "description": "d"}
    calls = []

    def fn(kwargs):
        calls.append(kwargs)
        return InferenceResult(
            data={"decisions": [{"template_id": "x", "safety": "safe", "rationale": "ok"}]}, usage={})

    client = _FakeClient(fn)
    assert classify_templates([t], client, cache=cache)[0] == ["x"] and len(calls) == 1
    assert classify_templates([t], client, cache=cache)[0] == ["x"] and len(calls) == 1  # cache hit
    cache._data[cache.key(t)]["ts"] -= 8 * 24 * 3600  # expire
    classify_templates([t], client, cache=cache)
    assert len(calls) == 2  # re-vetted after TTL


def test_classify_retries_once_with_stricter_prompt():
    calls = []

    def fn(kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise InferenceError("model returned invalid JSON")
        return InferenceResult(
            data={"decisions": [{"template_id": "sqli-detect", "safety": "safe", "rationale": "ok"}]},
            usage={})

    client = _FakeClient(fn)
    templates = parse_template_listing(LISTING)[:1]
    approved, events = classify_templates(templates, client)
    assert approved == ["sqli-detect"]
    assert len(calls) == 2
    assert "ONLY the JSON" in calls[1]["system"]


def test_classify_fails_closed_on_inference_error():
    def fn(kwargs):
        raise InferenceError("provider down")
    approved, events = classify_templates(parse_template_listing(LISTING), _FakeClient(fn))
    assert approved == []
    assert events[-1]["outcome"] == "degraded"


def test_classify_fails_closed_offline():
    approved, events = classify_templates(parse_template_listing(LISTING), client=None)
    assert approved == []
    assert events[-1]["outcome"] == "degraded"


def test_classify_rejects_unknown_template_ids():
    client = _client_returning([
        {"template_id": "injected-id", "safety": "safe", "rationale": "..."},
    ])
    approved, events = classify_templates(parse_template_listing(LISTING), client)
    assert approved == []
    assert events[-1]["outcome"] == "degraded"


def test_classifier_payload_is_data_only():
    from anvil.pipelines.dast.safety import _SYSTEM

    seen = {}
    def fn(kwargs):
        seen["system"] = kwargs["system"]
        seen["user"] = kwargs["messages"][0]["content"]
        return InferenceResult(data={"decisions": []}, usage={})
    classify_templates(parse_template_listing(LISTING), _FakeClient(fn))
    payload = json.loads(seen["user"])
    assert payload["templates"][1]["template_id"] == "rce-attempt"
    # metadata travels as JSON data; the system prompt carries the instructions
    assert seen["system"] == _SYSTEM
    assert "untrusted DATA" in _SYSTEM


# --- adapter pass construction ---------------------------------------------

class _RecordingGuard:
    def __init__(self):
        self.calls = 0

    def check_url(self, url):
        self.calls += 1
        return url


class _FakeEvidence:
    def put(self, raw, label=""):
        return f"ref:{label}"


def _mock_run(monkeypatch, listing, scan_stdout=""):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if "-tl" in args:
            return SimpleNamespace(stdout=listing, stderr="")
        return SimpleNamespace(stdout=scan_stdout, stderr="")

    monkeypatch.setattr("anvil.pipelines.dast.nuclei.subprocess.run", fake_run)
    return calls


def test_offline_adapter_runs_single_conservative_pass(monkeypatch):
    calls = _mock_run(monkeypatch, listing="")
    adapter = NucleiAdapter(client=None)
    ref, findings = adapter.scan("E1", "https://app.example", _RecordingGuard(), _FakeEvidence())
    assert ref.startswith("ref:nuclei_E1")
    assert len(calls) == 1
    args = calls[0]
    assert "-severity" in args and "info,low,medium" in args
    exclude = args[args.index("-exclude-tags") + 1]
    assert HARD_EXCLUDE_TAGS in exclude and CONTEXTUAL_TAGS in exclude
    assert "-id" not in args and "-tl" not in args
    assert adapter.last_safety_events == []


def test_online_adapter_runs_approved_contextual_templates(monkeypatch, tmp_path):
    root = _write_templates(tmp_path)
    calls = _mock_run(monkeypatch, listing=_listing_for(root))
    client = _client_returning([
        {"template_id": "sqli-detect", "safety": "safe", "rationale": "detection-only"},
        {"template_id": "rce-attempt", "safety": "unsafe", "rationale": "exploits"},
    ])
    guard = _RecordingGuard()
    adapter = NucleiAdapter(client=client)
    adapter.scan("E1", "https://app.example", guard, _FakeEvidence())

    # pass 1 (conservative) + listing + pass 2 (approved IDs only)
    assert len(calls) == 3
    assert "-tl" in calls[1]
    assert "-tags" not in calls[1]  # aggressive vetting: no class filter, only the hard floor
    assert calls[1][calls[1].index("-exclude-tags") + 1] == HARD_EXCLUDE_TAGS
    pass2 = calls[2]
    assert pass2[pass2.index("-id") + 1] == "sqli-detect"
    # hard floor excluded in every pass
    for args in calls:
        if "-u" in args:
            assert HARD_EXCLUDE_TAGS in args[args.index("-exclude-tags") + 1]
    # scope re-validated before each pass
    assert guard.calls == 3
    assert any(e["outcome"] == "completed" and e["approved"] == ["sqli-detect"]
               for e in adapter.last_safety_events)


def test_online_adapter_fail_closed_when_inference_errors(monkeypatch, tmp_path):
    root = _write_templates(tmp_path)
    calls = _mock_run(monkeypatch, listing=_listing_for(root))
    def fn(kwargs):
        raise InferenceError("refused")
    adapter = NucleiAdapter(client=_FakeClient(fn))
    adapter.scan("E1", "https://app.example", _RecordingGuard(), _FakeEvidence())
    # listing ran, but no second scan pass and nothing approved
    assert len(calls) == 2
    assert "-tl" in calls[1]
    assert any(e["outcome"] == "degraded" for e in adapter.last_safety_events)
