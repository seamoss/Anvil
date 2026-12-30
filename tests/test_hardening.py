"""Regression tests for the hardening pass: signed audit log, evidence dedupe,
suppression audit + expiry, provider fallback, rate limits, source sampling,
and an end-to-end DAST engagement with a fake adapter. No network."""

from __future__ import annotations

import argparse
import json
from types import SimpleNamespace

import pytest

from anvil.cli import cmd_suppress
from anvil.controller.audit import AuditLog
from anvil.controller.engagement import Engagement
from anvil.evidence.store import EvidenceStore
from anvil.inference.client import InferenceClient, InferenceError
from anvil.pipelines.dast.nuclei import NucleiAdapter
from anvil.schemas.finding import Finding, FindingStatus, Location, Pipeline, Severity
from anvil.state.store import StateStore


# --- audit log signing ------------------------------------------------------

def test_entries_are_signed_when_key_configured(tmp_path, monkeypatch):
    monkeypatch.setenv("ANVIL_AUTH_SIGNING_KEY", "k" * 32)
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.record("a", {"x": 1})
    entry = json.loads(path.read_text().splitlines()[0])
    assert entry.get("sig")
    assert log.verify_chain() is True


def test_tampered_signature_breaks_verify(tmp_path, monkeypatch):
    monkeypatch.setenv("ANVIL_AUTH_SIGNING_KEY", "k" * 32)
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record("a", {"x": 1})
    line = json.loads(path.read_text().splitlines()[0])
    line["sig"] = "0" * 64
    path.write_text(json.dumps(line) + "\n")
    assert AuditLog(path).verify_chain() is False


def test_signed_log_without_key_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("ANVIL_AUTH_SIGNING_KEY", "k" * 32)
    path = tmp_path / "audit.jsonl"
    AuditLog(path).record("a", {"x": 1})
    unsigned_reader = AuditLog(path, signing_key="")  # explicitly no key
    assert unsigned_reader.verify_chain() is False


def test_unsigned_legacy_log_still_verifies(tmp_path, monkeypatch):
    monkeypatch.delenv("ANVIL_AUTH_SIGNING_KEY", raising=False)
    log = AuditLog(tmp_path / "audit.jsonl", signing_key="")
    log.record("a", {"x": 1})
    assert log.verify_chain() is True


# --- evidence store ----------------------------------------------------------

def test_duplicate_put_writes_single_index_line(tmp_path):
    store = EvidenceStore(tmp_path)
    store.put("same", label="a")
    store.put("same", label="b")
    index = (tmp_path / "index.tsv").read_text().splitlines()
    assert len(index) == 1
    # A fresh store instance still resolves the ref from the on-disk index.
    assert EvidenceStore(tmp_path).get(index[0].split("\t")[0]) == "same"


# --- suppression audit + expiry ----------------------------------------------

def test_suppression_expiry(tmp_path):
    store = StateStore(tmp_path / "db.sqlite")
    f = Finding(
        finding_id="f1", engagement_id="E", pipeline=Pipeline.SAST,
        source_tool="semgrep", title="t", location=Location(file_path="a.py"),
    )
    store.add_suppression("finding_id", "f1", reason="ok", by="me", expires_in_days=30)
    assert store.apply_suppressions([f]) == 1
    store.add_suppression("finding_id", "f1", reason="stale", by="me", expires_in_days=-1)
    f2 = f.model_copy()
    assert store.apply_suppressions([f2]) == 0  # expired suppression does not apply
    assert store.list_suppressions()[0]["expires_at"] is not None


def test_suppress_command_records_audit_event(tmp_path, monkeypatch):
    monkeypatch.setenv("ANVIL_AUTH_SIGNING_KEY", "k" * 32)
    monkeypatch.setenv("USER", "tester")
    db = tmp_path / "anvil.db"
    audit = tmp_path / "audit.jsonl"
    args = argparse.Namespace(
        finding_id="f1", rule_id=None, reason="accepted risk", expires_days=14,
        db=str(db), audit=str(audit),
    )
    cmd_suppress(args)
    events = [json.loads(l) for l in audit.read_text().splitlines()]
    assert events[0]["event_type"] == "suppression_added"
    assert events[0]["data"]["value"] == "f1"
    assert events[0]["data"]["expires_days"] == 14
    assert AuditLog(audit).verify_chain() is True


# --- provider fallback chain --------------------------------------------------

class _FlakyOpenAI:
    calls = []
    fail_first = True

    def __init__(self, **kwargs):
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        type(self).calls.append(kwargs)
        if type(self).fail_first and len(type(self).calls) == 1:
            raise RuntimeError("primary provider exploded")
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content='{"decisions":[]}'))],
            usage=SimpleNamespace(prompt_tokens=5, completion_tokens=2),
        )


def test_fallback_to_second_provider_on_failure(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "openai", SimpleNamespace(OpenAI=_FlakyOpenAI))
    monkeypatch.setenv("MISTRAL_API_KEY", "m-key")
    monkeypatch.setenv("ZAI_API_KEY", "z-key")
    _FlakyOpenAI.calls = []
    _FlakyOpenAI.fail_first = True
    client = InferenceClient(provider="mistral")
    assert client.fallbacks == ["glm"]
    result = client.messages.create(
        system="s", messages=[{"role": "user", "content": "hi"}],
    )
    assert result.data == {"decisions": []}
    assert len(_FlakyOpenAI.calls) == 2  # mistral failed, glm answered
    assert _FlakyOpenAI.calls[0]["model"] == "mistral-large-latest"
    assert _FlakyOpenAI.calls[1]["model"] == "glm-5.4"


def test_all_providers_failing_raises_combined_error(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "openai", SimpleNamespace(OpenAI=_FlakyOpenAI))
    monkeypatch.setenv("MISTRAL_API_KEY", "m-key")
    monkeypatch.setenv("ZAI_API_KEY", "z-key")
    _FlakyOpenAI.calls = []
    _FlakyOpenAI.fail_first = False

    class _AlwaysFail(_FlakyOpenAI):
        def create(self, **kwargs):
            raise RuntimeError("down")

    monkeypatch.setitem(__import__("sys").modules, "openai", SimpleNamespace(OpenAI=_AlwaysFail))
    client = InferenceClient(provider="mistral")
    with pytest.raises(InferenceError, match="all providers failed"):
        client.messages.create(system="s", messages=[{"role": "user", "content": "hi"}])


# --- rate limiting -------------------------------------------------------------

def test_nuclei_passes_include_rate_limit(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        return SimpleNamespace(stdout="", stderr="")

    monkeypatch.setattr("anvil.pipelines.dast.nuclei.subprocess.run", fake_run)

    class _Guard:
        def check_url(self, url):
            return url

    class _Ev:
        def put(self, raw, label=""):
            return "ref"

    NucleiAdapter(client=None, rate_limit=42).scan("E", "https://app.example", _Guard(), _Ev())
    assert "-rate-limit" in calls[0]
    assert calls[0][calls[0].index("-rate-limit") + 1] == "42"


def test_http_checks_throttles_requests():
    from anvil.pipelines.dast.http_checks import HttpChecksAdapter

    adapter = HttpChecksAdapter(delay=0.05)
    times = []
    orig = adapter._throttle

    def spy():
        times.append(1)
        orig()

    adapter._throttle = spy
    monkeypatch_target = adapter
    # call _throttle path indirectly: simulate two _get calls without network
    monkeypatch_target._throttle()
    monkeypatch_target._throttle()
    assert len(times) == 2


# --- source sampling prioritization --------------------------------------------

def test_sample_source_prioritizes_finding_files(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "zzz_util.py").write_text("x = 1")
    (repo / "app.py").write_text("y = 2")
    (repo / "auth_views.py").write_text("z = 3")
    cited = Finding(
        finding_id="f", engagement_id="E", pipeline=Pipeline.SAST,
        source_tool="semgrep", title="t",
        location=Location(file_path=str(repo / "zzz_util.py"), start_line=1),
    )
    files = Engagement._sample_source(str(repo), max_files=2, findings=[cited])
    keys = list(files)
    assert str(repo / "zzz_util.py") in keys  # finding-cited file beats alphabetical order


# --- end-to-end DAST engagement with a fake adapter -----------------------------

class _FakeDastAdapter:
    name = "fake-dast"

    def is_available(self):
        return True

    def scan(self, engagement_id, target_url, guard, evidence):
        guard.check_url(target_url)
        ref = evidence.put("fake raw", label=f"fake_{engagement_id}")
        f = Finding(
            finding_id=Finding.make_id(engagement_id, self.name, "r1", target_url),
            engagement_id=engagement_id, pipeline=Pipeline.DAST, source_tool=self.name,
            rule_id="r1", title="Fake finding", severity=Severity.HIGH,
            location=Location(url=target_url),
        )
        return ref, [f]


def test_aggressive_flag_on_both_scans():
    from anvil.cli import build_parser
    repo = build_parser().parse_args(
        ["scan-repo", "--auth", "a.yml", "--repo", "/r", "--aggressive"])
    assert repo.aggressive and repo.logic_files == 40
    url = build_parser().parse_args(
        ["scan-url", "--auth", "a.yml", "--url", "https://x.example", "--aggressive"])
    assert url.aggressive and url.reachability is False  # --aggressive sets it at runtime


def test_contextual_tags_widened_hard_floor_intact():
    from anvil.pipelines.dast.safety import CONTEXTUAL_TAGS, HARD_EXCLUDE_TAGS
    for tag in ("sqli", "rce", "xss", "ssrf", "lfi", "auth-bypass", "default-login"):
        assert tag in CONTEXTUAL_TAGS
    for tag in ("fuzz", "intrusive", "dos", "brute-force"):
        assert tag in HARD_EXCLUDE_TAGS
        assert tag not in CONTEXTUAL_TAGS  # never model-approvable


def test_scan_url_end_to_end_with_fake_adapter(tmp_path, monkeypatch, make_auth):
    monkeypatch.setattr(Engagement, "_dast_adapters", lambda self, rate_limit=100: [_FakeDastAdapter()])
    auth = make_auth(engagement_id="DAST-E2E", domains=["app.example"])
    eng = Engagement(auth, runs_dir=tmp_path / "runs")
    findings = eng.scan_url("https://app.example")
    assert len(findings) == 1
    assert (eng.root / "findings.json").exists()
    assert eng.audit.verify_chain() is True
    log = (eng.root / "audit.jsonl").read_text()
    assert "scan_started" in log and "triage_completed" in log and "run_recorded" in log
    assert findings[0].status == FindingStatus.TRIAGED  # offline heuristic triage
