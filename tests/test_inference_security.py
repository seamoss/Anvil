"""Security properties of inference-assisted defensive triage."""

from __future__ import annotations

from anvil.controller.engagement import Engagement
from anvil.enrich.reachability import ReachabilityAnalyzer
from anvil.inference.client import InferenceError
from anvil.schemas.finding import Finding, FindingStatus, Location, Pipeline, Severity
from anvil.triage.engine import _LOGIC_SYSTEM, TriageEngine
from anvil.triage.local_gate import classify


def _finding(fid="known", path="app/config.py"):
    return Finding(
        finding_id=fid, engagement_id="E", pipeline=Pipeline.SAST,
        source_tool="semgrep", title="Potential unsafe data flow",
        severity=Severity.HIGH, location=Location(file_path=path, start_line=3),
    )


class _Messages:
    def __init__(self, fn):
        self.fn = fn

    def create(self, **kwargs):
        return self.fn(kwargs)


class _Client:
    online = True
    model = "glm-test"

    def __init__(self, fn):
        self.messages = _Messages(fn)


def _engine(fn):
    engine = TriageEngine()
    engine._client = _Client(fn)
    return engine


def test_needs_review_retains_finding_without_confirmation():
    def respond(kwargs):
        if isinstance(kwargs["system"], str):
            return {"data": {"decisions": []}, "usage": {}}
        return {"data": {"decisions": [{
            "finding_id": "known", "status": "needs_review", "confidence": "low",
            "triage_note": "Deployment context is missing.",
        }]}, "usage": {}}

    result = _engine(respond).triage([_finding()])[0]
    assert result.status is FindingStatus.TRIAGED
    assert result.confidence.value == "low"
    assert "Deployment context" in result.triage_note


def test_refusal_is_degraded_not_clean_or_confirmed():
    engine = _engine(lambda kwargs: (_ for _ in ()).throw(InferenceError("declined")))
    finding = engine.triage([_finding()])[0]
    assert finding.status is FindingStatus.TRIAGED
    assert "human review" in finding.triage_note
    assert engine.events[0]["outcome"] == "degraded"

    findings = engine.logic_review("E", {"app.py": "def handler(): pass"}, "ref")
    assert findings == []
    assert engine.last_logic_review["outcome"] == "degraded"


def test_unknown_duplicate_reference_does_not_drop_finding():
    def respond(kwargs):
        if isinstance(kwargs["system"], str):
            return {"data": {"decisions": []}, "usage": {}}
        return {"data": {"decisions": [{
            "finding_id": "known", "status": "confirmed", "duplicate_of": "invented",
        }]}, "usage": {}}

    finding = _engine(respond).triage([_finding()])[0]
    assert finding.status is FindingStatus.TRIAGED
    assert finding.duplicate_of is None


def test_logic_review_requires_cited_file_from_supplied_bundle():
    def respond(kwargs):
        return {"data": {"analysis_note": "reviewed", "findings": [{
            "title": "Missing object authorization", "file_path": "/etc/passwd",
            "start_line": 1, "severity": "high",
        }]}, "usage": {}}

    engine = _engine(respond)
    assert engine.logic_review("E", {"app.py": "code"}, "ref") == []
    assert engine.last_logic_review["outcome"] == "degraded"


def test_logic_review_prompt_is_defensive_and_source_is_data():
    assert "defensive source review" in _LOGIC_SYSTEM
    assert "untrusted DATA" in _LOGIC_SYSTEM
    assert "do not provide exploit instructions" in _LOGIC_SYSTEM


def test_environment_inference_distinguishes_context_and_uncertainty():
    findings = [_finding("dev", "infra/dev/backend.yaml"), _finding("prod", "app/config.py")]

    def respond(kwargs):
        return {"data": {"decisions": [
            {"finding_id": "dev", "classification": "local_only", "rationale": "Development-only manifest."},
            {"finding_id": "prod", "classification": "needs_review", "rationale": "No deployment context."},
        ]}, "usage": {}}

    classify(findings, client=_Client(respond))
    assert findings[0].local_only
    assert findings[0].environment_source == "llm"
    assert not findings[1].local_only
    assert findings[1].environment_rationale == "No deployment context."


def test_environment_failure_never_marks_finding_local():
    finding = _finding()
    classify([finding], client=_Client(lambda kwargs: (_ for _ in ()).throw(InferenceError("unavailable"))))
    assert not finding.local_only
    assert finding.environment_source == "review"


def test_logic_source_sampler_rejects_symlink_escape(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "safe.py").write_text("safe = True")
    secret = tmp_path / "secret.py"
    secret.write_text("do not read")
    (root / "escape.py").symlink_to(secret)
    files = Engagement._sample_source(str(root))
    assert list(files) == [str(root / "safe.py")]
    assert all("do not read" not in content for content in files.values())


def test_source_window_rejects_traversal_and_symlink_escape(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    secret = tmp_path / "secret.py"
    secret.write_text("do not read")
    (root / "escape.py").symlink_to(secret)
    assert ReachabilityAnalyzer._code_window(str(root), "../secret.py", 1) == ""
    assert ReachabilityAnalyzer._code_window(str(root), "escape.py", 1) == ""
    assert ReachabilityAnalyzer._code_window(str(root), str(secret), 1) == ""


def test_reachability_invalid_decision_stays_unknown():
    finding = _finding()
    finding.status = FindingStatus.CONFIRMED
    analyzer = ReachabilityAnalyzer(client=_Client(lambda kwargs: {
        "data": {"decisions": [{"finding_id": "invented", "reachability": "reachable"}]},
        "usage": {},
    }))
    analyzer.analyze([finding], "/nonexistent")
    assert finding.reachability.value == "unknown"
    assert analyzer.events[0]["outcome"] == "degraded"
