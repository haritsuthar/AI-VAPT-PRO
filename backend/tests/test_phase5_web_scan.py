"""
Phase 5 tests — web vulnerability scanning against an authorized local lab.

Coverage:
  * Authorization gate for URL-form lab targets (allow local, deny public)
  * Classifier enrichment for the new/aliased finding types (XXE, open
    redirect, missing headers, injection variants)
  * Normalizer schema: confirmed/suspected status, CWE, remediation, honest
    CVSS provenance labelling, alias canonicalization
  * Simple web engine end-to-end on the lab (SQLi URL+form, reflected XSS,
    open redirect, path traversal, missing security headers)
  * XXE tester end-to-end on the lab (reflection-confirmed finding)
  * False-positive database check integration sanity
"""

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.authorization import authorize_target  # noqa: E402
from scanner.web_scanner import WebScanner  # noqa: E402
from scanner.web.xxe_tester import XXETester  # noqa: E402
from scanner.web.vulnerability_classifier import VulnerabilityClassifier  # noqa: E402
from scanner.web.finding_normalizer import (  # noqa: E402
    normalize_simple_findings,
    normalize_orchestrator_findings,
    standardize_web_results,
)

try:
    from tests.web_lab import VulnLab  # noqa: E402
except ImportError:  # direct pytest invocation without package context
    from web_lab import VulnLab  # noqa: E402


# ── Authorization: URL-form lab targets ───────────────────────────────────────

class TestAuthorizationURL:
    def test_local_url_allowed(self):
        ok, reason = authorize_target("http://127.0.0.1:8000/scan")
        assert ok is True
        assert "Local/lab URL" in reason

    def test_localhost_url_allowed(self):
        ok, _ = authorize_target("http://localhost:5173/")
        assert ok is True

    def test_public_url_denied(self):
        ok, reason = authorize_target("https://public-target.example.com/app")
        assert ok is False
        assert "denied by default" in reason

    def test_url_scope_entry_authorizes_public(self):
        ok, _ = authorize_target("https://app.mycorp.example.com/x", scope=["mycorp.example.com"])
        assert ok is True


# ── Classifier enrichment ────────────────────────────────────────────────────

class TestClassifierEnrichment:
    CASES = {
        "XML External Entity (XXE)": "CWE-611",
        "Open Redirect": "CWE-601",
        "Missing Security Header": "CWE-693",
        "Command Injection": "CWE-77",
        "NoSQL Injection": "CWE-943",
        "LDAP Injection": "CWE-90",
        "Reflected XSS": "CWE-79",
        "SQL Injection (Form)": "CWE-89",
        "Path Traversal / Local File Inclusion": "CWE-22",
    }

    @pytest.mark.parametrize("finding_type,expected_cwe", sorted(CASES.items()))
    def test_cwe_mapping(self, finding_type, expected_cwe):
        assert VulnerabilityClassifier.classify(finding_type)["cwe_id"] == expected_cwe

    @pytest.mark.parametrize("finding_type", sorted(CASES))
    def test_remediation_present(self, finding_type):
        tips = VulnerabilityClassifier.get_remediation_tips(finding_type)
        assert tips and "Consult security team" not in tips[0]


# ── Normalizer schema ─────────────────────────────────────────────────────────

class TestNormalizer:
    def test_simple_alias_canonicalized_and_enriched(self):
        raw = [{
            "type": "Reflected XSS (Form)",
            "severity": "High",
            "location": "http://lab/login",
            "parameter": "username",
            "payload": "<script>alert(1)</script>",
            "evidence": "Payload reflected in response",
        }]
        out = normalize_simple_findings(raw)
        assert len(out) == 1
        f = out[0]
        assert f["name"] == "Cross-Site Scripting"
        assert f["cwe_id"] == "CWE-79"
        assert f["owasp_category"].startswith("A0")
        assert f["status"] == "confirmed"
        assert f["remediation"]
        assert f["confidence"]["score"] >= 80
        assert f["cvss"] == {"score": None, "source": "none"}
        assert f["finding_id"].startswith("WEB-")

    def test_orchestrator_status_thresholds_and_cvss_provenance(self):
        high = [{
            "type": "SQL Injection", "severity": "Critical", "url": "http://lab/s",
            "parameter": "q", "evidence": "SQL error in response",
            "confidence_score": 85, "confidence_level": "High",
            "false_positive_risk": 0.1, "cvss_score": 9.0,
        }]
        low = [{
            "type": "Business Logic", "severity": "Medium", "url": "http://lab/b",
            "evidence": "heuristic only", "confidence_score": 55,
            "confidence_level": "Low", "false_positive_risk": 0.6,
        }]
        out = normalize_orchestrator_findings(high + low)
        assert out[0]["status"] == "confirmed"
        assert out[0]["cvss"] == {"score": 9.0, "source": "estimated-from-severity"}
        assert out[1]["status"] == "suspected"
        assert out[1]["cvss"] == {"score": None, "source": "none"}

    def test_standardize_payload_shapes(self):
        simple = standardize_web_results(
            {"target": "http://lab", "findings": [
                {"type": "Open Redirect", "severity": "Medium",
                 "location": "http://lab/r", "parameter": "next",
                 "payload": "https://evil.example.com",
                 "evidence": "Redirects to payload"}]},
            engine="simple")
        assert simple["total"] == 1 and simple["total_findings"] == 1
        assert simple["summary"]["by_status"]["confirmed"] == 1

        orch = standardize_web_results(
            {"metadata": {"target_url": "http://lab"}, "findings": [],
             "statistics": {"total_findings": 0}},
            engine="orchestrator")
        assert orch["engine"] == "orchestrator"
        assert orch["total_findings"] == 0
        assert orch["summary"]["by_status"] == {"confirmed": 0, "suspected": 0}


# ── End-to-end: simple web engine against the lab ─────────────────────────────

class TestSimpleEngineOnLab:
    async def test_detects_all_planted_vulnerabilities(self):
        lab = await VulnLab().start()
        try:
            scanner = WebScanner(lab.url, timeout=5, depth=3)
            raw = await scanner.run()
            payload = standardize_web_results(raw, engine="simple")
            names = {f["name"] for f in payload["findings"]}

            assert "SQL Injection" in names, f"missing SQLi in {names}"
            assert "Cross-Site Scripting" in names, f"missing XSS in {names}"
            assert "Open Redirect" in names, f"missing redirect in {names}"
            assert "Missing Security Header" in names, f"missing headers in {names}"

            for f in payload["findings"]:
                assert f["status"] == "confirmed"
                assert f["evidence"]
                assert f["cwe_id"].startswith("CWE-")
                assert isinstance(f["remediation"], list) and f["remediation"]
                assert f["cvss"]["score"] is None  # nothing fabricated
        finally:
            await lab.stop()


# ── End-to-end: XXE tester against the lab ──────────────────────────────────

class TestXXEOnLab:
    async def test_reflection_confirmed_with_cwe_after_normalization(self):
        lab = await VulnLab().start()
        try:
            tester = XXETester(timeout=5)
            # The tester is synchronous (requests-based); run it off the event
            # loop so the lab server stays schedulable while it probes.
            findings = await asyncio.to_thread(tester.test_target, lab.url, 3)
            assert findings, "XXE tester produced no findings against the lab"
            f0 = findings[0]
            assert f0["type"] == "XML External Entity (XXE)"
            assert f0["status"] == "confirmed"
            assert f0["evidence"] and "reflected" in f0["evidence"]
            assert "http" not in f0["payload"].split("SYSTEM")[-1] or "127.0.0.1" in f0["payload"]

            normalized = normalize_orchestrator_findings(findings)
            assert normalized[0]["cwe_id"] == "CWE-611"
            assert normalized[0]["cvss"] == {"score": None, "source": "none"}
            assert normalized[0]["remediation"]
        finally:
            await lab.stop()

    async def test_clean_endpoint_yields_no_findings(self):
        lab = await VulnLab().start()
        try:
            tester = XXETester(timeout=5)
            findings = await asyncio.to_thread(
                tester.test_url, lab.url + "/docs/index", 1)
            assert findings == []
        finally:
            await lab.stop()


# ── False-positive database integration sanity ────────────────────────────────

class TestFPDatabaseIntegration:
    def test_check_returns_structured_tuple(self):
        from scanner.web.fp_pattern_database import FalsePositivePatternDB
        db = FalsePositivePatternDB()
        result = db.check_finding_against_patterns(
            {"name": "Cross-Site Scripting", "evidence": "payload reflected in body",
             "description": "reflected XSS", "url": "http://lab/s?q=x"})
        assert isinstance(result, tuple) and len(result) == 3
        is_fp, reason, matched = result
        assert isinstance(is_fp, bool)
        assert isinstance(reason, str)
        assert isinstance(matched, list)
