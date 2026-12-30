"""nuclei adapter — DAST scanner with an inference-gated safety posture.

Two passes, both non-destructive:

1. Conservative pass: `info`/`low`/`medium` severity, safe tag set
   (misconfigurations, exposures, TLS, tech detection).
2. Contextual pass (only when an inference client is online): templates in
   classes the old bytecheck blanket-blocked (`sqli`, `rce`) are vetted
   per-template by the model (see `safety.py`); only templates positively
   classified as detection-only run, by explicit template ID.

The deterministic hard floor — `fuzz,intrusive,dos,brute-force` plus no
out-of-band callbacks — is excluded in every pass and is never model-approved.
If inference is unavailable or uncertain, pass 2 simply approves nothing
(fail-closed to the conservative posture).

Install:  brew install nuclei      (or see https://github.com/projectdiscovery/nuclei)
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from anvil.controller.scope_guard import ScopeGuard
from anvil.evidence.store import EvidenceStore
from anvil.inference.client import InferenceClient
from anvil.pipelines.dast.base import DastAdapter
from anvil.pipelines.dast.safety import (
    CONTEXTUAL_TAGS,
    HARD_EXCLUDE_TAGS,
    VettingCache,
    classify_templates,
    parse_template_paths,
    templates_from_paths,
)
from anvil.schemas.finding import (
    Confidence,
    Finding,
    Location,
    Pipeline,
    Severity,
)

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "unknown": Severity.INFO,
}

# Conservative pass: safe tag set only; contextual classes stay excluded here.
_SAFE_TAGS = "misconfig,exposure,tech,ssl,dns,tls"


class NucleiAdapter(DastAdapter):
    binary = "nuclei"

    def __init__(self, timeout: int = 1800, client: Optional[InferenceClient] = None,
                 rate_limit: int = 100, vetting_cache_path: Optional[str] = None):
        self.timeout = timeout
        self.client = client
        self.rate_limit = rate_limit  # max requests/sec against the live target
        self.last_safety_events: List[dict] = []
        self._cache = VettingCache(vetting_cache_path) if vetting_cache_path else None

    @property
    def name(self) -> str:
        return "nuclei"

    def _base_args(self, target_url: str) -> List[str]:
        return [
            self.binary,
            "-u", target_url,
            "-jsonl",
            "-rate-limit", str(self.rate_limit),  # don't hammer the live target
            "-no-interactsh",  # no out-of-band callbacks
            "-disable-update-check",
            "-silent",
        ]

    def _run(self, args: List[str]) -> subprocess.CompletedProcess:
        return subprocess.run(args, capture_output=True, text=True, timeout=self.timeout)

    def _parse_findings(self, engagement_id: str, stdout: str, ref: str) -> List[Finding]:
        findings: List[Finding] = []
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            findings.append(self._to_finding(engagement_id, json.loads(line), ref))
        return findings

    def _approved_contextual_ids(self) -> Tuple[List[str], List[dict]]:
        """List contextual-class templates and vet each with the model.
        Fail-closed: offline/uncertain inference approves nothing."""
        # Aggressive: vet EVERY template outside the hard floor — no -tags filter.
        listing = self._run([
            self.binary, "-tl",
            "-exclude-tags", HARD_EXCLUDE_TAGS,
            "-disable-update-check", "-silent",
        ])
        # nuclei v3 `-tl` prints relative template paths; the banner line names
        # the templates root. Fall back to the conventional location.
        root = next(
            (ln.split(" for ", 1)[1].strip()
             for ln in (listing.stdout or "").splitlines() if " for " in ln and ln.startswith("Listing")),
            str(Path.home() / "nuclei-templates"),
        )
        templates = templates_from_paths(parse_template_paths(listing.stdout), root)
        return classify_templates(templates, client=self.client, cache=self._cache)

    def scan(
        self,
        engagement_id: str,
        target_url: str,
        guard: ScopeGuard,
        evidence: EvidenceStore,
    ) -> Tuple[str, List[Finding]]:
        # Re-validate at request time — this is the guard's whole point.
        guard.check_url(target_url)

        # Pass 1: conservative bytecheck posture (unchanged fallback). The
        # deterministic hard floor plus the contextual classes are excluded here.
        pass1 = self._run([
            *self._base_args(target_url),
            "-severity", "info,low,medium",
            "-tags", _SAFE_TAGS,
            "-exclude-tags", f"{HARD_EXCLUDE_TAGS},{CONTEXTUAL_TAGS}",
        ])

        # Pass 2: model-vetted contextual templates (sqli/rce detection), by ID.
        self.last_safety_events = []
        pass2_raw = ""
        approved: List[str] = []
        if self.client is not None and getattr(self.client, "online", False):
            guard.check_url(target_url)  # re-validate before the second pass
            approved, self.last_safety_events = self._approved_contextual_ids()
            if approved:
                guard.check_url(target_url)
                pass2 = self._run([
                    *self._base_args(target_url),
                    "-id", ",".join(approved),
                    "-exclude-tags", HARD_EXCLUDE_TAGS,  # hard floor still applies
                ])
                pass2_raw = pass2.stdout or ""

        raw = "\n".join(p for p in (pass1.stdout or pass1.stderr, pass2_raw) if p)
        ref = evidence.put(raw, label=f"nuclei_{engagement_id}")
        findings = self._parse_findings(engagement_id, pass1.stdout or "", ref)
        findings += self._parse_findings(engagement_id, pass2_raw, ref)
        return ref, findings

    def _to_finding(self, engagement_id: str, result: dict, ref: str) -> Finding:
        info = result.get("info", {})
        template_id = result.get("template-id", "unknown")
        matched = result.get("matched-at") or result.get("host", "")

        classification = info.get("classification", {}) or {}
        cwe = classification.get("cwe-id", []) or []
        if isinstance(cwe, str):
            cwe = [cwe]
        cwe = [c.upper() for c in cwe]

        location = Location(url=matched, http_method="GET")

        return Finding(
            finding_id=Finding.make_id(engagement_id, self.name, template_id, matched),
            engagement_id=engagement_id,
            pipeline=Pipeline.DAST,
            source_tool=self.name,
            rule_id=template_id,
            title=info.get("name", template_id),
            description=info.get("description", ""),
            remediation=info.get("remediation", "") or "",
            severity=_SEVERITY_MAP.get(info.get("severity", "info"), Severity.INFO),
            confidence=Confidence.MEDIUM,
            cwe=cwe,
            cvss_score=classification.get("cvss-score"),
            cvss_vector=classification.get("cvss-metrics"),
            location=location,
            evidence_ref=ref,
        )
