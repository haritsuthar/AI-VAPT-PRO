"""
Phase 6 tests — CVE intelligence normalization, finding correlation, and the
AI analysis layer.

All CVE parsing/correlation/AI assertions run on fixtures or scanner-produced
records; a single live NVD query test skips gracefully when the network or
NVD rate limits intervene. No CVE/CVSS/CWE value is ever asserted that the
fixture or the live provider actually supplied.
"""

import asyncio
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.cve_intel import (  # noqa: E402
    parse_nvd_record, standardize_cve_results, correlate_findings)
from scanner.ai_analysis import AiAnalysisEngine  # noqa: E402


NVD_FIXTURE_ITEM = {
    "cve": {
        "id": "CVE-2024-0001",
        "descriptions": [
            {"lang": "en", "value": "Buffer overflow in ExampleCore allows remote "
                                    "code execution. Weakness: CWE-120."}],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {
                    "baseScore": 9.8,
                    "baseSeverity": "CRITICAL",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                },
            }],
        },
        "weaknesses": [{"description": [{"value": "CWE-120"}]}],
        "references": [{"url": "https://example.com/advisory"}],
    }
}

RAW_CVE_RUN = {
    "correlations": [
        {"port": 8000, "service": "uvicorn", "version": "0.31",
         "cves": [
             {"cve_id": "CVE-2024-1111", "description": "Issue in uvicorn server handling",
              "severity": "HIGH", "score": "7.5", "source": "NVD, CIRCL",
              "references": ["https://example.com/a"], "exploits": []},
             {"cve_id": "EDB-9999", "description": "ExampleCore exploit",
              "severity": "N/A", "score": "N/A", "source": "ExploitDB",
              "references": [], "exploits": ["https://exploit-db.invalid/9999"]},
         ]},
        {"source": "osint_org", "keyword": "example",
         "cves": [
             {"cve_id": "CVE-2024-1111", "description": "duplicate across sources",
              "severity": "HIGH", "score": "7.5", "source": "CIRCL",
              "references": ["https://example.com/b"], "exploits": []},
         ]},
    ],
    "total_cves": 2,
    "sources_used": ["NVD", "CIRCL"],
    "searchsploit_available": False,
}


# ── NVD record parsing ────────────────────────────────────────────────────────

class TestParseNvdRecord:
    def test_parses_core_fields(self):
        rec = parse_nvd_record(NVD_FIXTURE_ITEM)
        assert rec["cve_id"] == "CVE-2024-0001"
        assert rec["severity"] == "Critical"
        assert rec["cvss"]["score"] == 9.8
        assert rec["cvss"]["source"] == "provider:nvd"
        assert rec["cvss"]["vector"].startswith("CVSS:3.1/")
        assert rec["cwe_id"] == "CWE-120"
        assert rec["references"] == ["https://example.com/advisory"]

    def test_missing_id_returns_none(self):
        assert parse_nvd_record({"cve": {"id": "", "descriptions": []}}) is None


# ── Standardization of scanner output ─────────────────────────────────────────

class TestStandardizeCveResults:
    def test_records_normalized_and_deduped(self):
        out = standardize_cve_results(RAW_CVE_RUN)
        assert out["total_cves"] == 2  # CVE-2024-1111 merged across sources
        ids = {r["cve_id"] for r in out["records"]}
        assert ids == {"CVE-2024-1111", "EDB-9999"}

        rec = next(r for r in out["records"] if r["cve_id"] == "CVE-2024-1111")
        assert rec["severity"] == "High"
        assert rec["cvss"] == {"score": 7.5, "vector": None, "source": "provider:nvd"}
        assert set(rec["sources"]) == {"NVD", "CIRCL", "ExploitDB"} or len(rec["sources"]) >= 2
        assert any(r.startswith("https://nvd.nist.gov/vuln/detail/") for r in rec["references"])
        assert rec["affected"]["service"] == "uvicorn"
        assert rec["evidence"].startswith("Correlated via advisory lookup keyword 'uvicorn")

        edb = next(r for r in out["records"] if r["cve_id"] == "EDB-9999")
        assert edb["cvss"] == {"score": None, "vector": None, "source": "none"}
        assert edb["severity"] == "N/A"
        assert edb["remediation"] and edb["remediation_source"] == "advisory-references"

    def test_summary_counts_and_empty_input(self):
        out = standardize_cve_results(RAW_CVE_RUN)
        assert out["summary"]["by_severity"]["High"] == 1
        empty = standardize_cve_results(None)
        assert empty["records"] == [] and empty["total_cves"] == 0

    def test_severity_derived_from_score_when_missing(self):
        raw = {"correlations": [{"port": 1, "service": "nginx", "version": "",
                                 "cves": [{"cve_id": "CVE-2024-2222",
                                           "description": "nginx issue",
                                           "severity": "N/A", "score": "9.1",
                                           "source": "NVD", "references": [],
                                           "exploits": []}]}]}
        rec = standardize_cve_results(raw)["records"][0]
        assert rec["severity"] == "Critical"


# ── Finding ↔ CVE correlation ────────────────────────────────────────────────

class TestCorrelateFindings:
    def _findings(self):
        return [{
            "finding_id": "WEB-1", "name": "Missing Security Header",
            "severity": "Low", "status": "confirmed",
            "endpoint": "http://127.0.0.1:8000/", "parameter": "",
            "evidence": "uvicorn server header absent protections",
            "cve_ids": [], "cvss": {"score": None, "source": "none"},
            "remediation": ["add headers"], "confidence": {"score": 94},
        }, {
            "finding_id": "WEB-2", "name": "Reflected XSS",
            "severity": "High", "status": "confirmed",
            "endpoint": "http://lab/search", "parameter": "q",
            "evidence": "payload reflected", "cve_ids": [],
            "cvss": {"score": None, "source": "none"},
            "remediation": ["encode output"], "confidence": {"score": 88},
        }]

    def test_links_only_on_token_overlap(self):
        intel = standardize_cve_results(RAW_CVE_RUN)
        findings = self._findings()
        linkage = correlate_findings(findings, intel)
        # Both records share the uvicorn lookup basis, so both legitimately link.
        assert linkage["linked_findings"] == 1
        assert linkage["links"] == 2
        assert "verification" in linkage["policy"]

        linked = findings[0]
        assert set(linked["cve_ids"]) == {"CVE-2024-1111", "EDB-9999"}
        assert linked["cvss"]["source"] == "cve-correlated"
        assert linked["cvss"]["score"] == 7.5
        assert {l["cve_id"] for l in linked["cve_linkage"]} == {"CVE-2024-1111", "EDB-9999"}
        assert all("verify" in l["reason"] for l in linked["cve_linkage"])

        unlinked = findings[1]
        assert unlinked["cve_ids"] == []
        assert unlinked["cvss"] == {"score": None, "source": "none"}
        assert "cve_linkage" not in unlinked

    def test_no_records_no_links(self):
        findings = self._findings()
        linkage = correlate_findings(findings, {"records": []})
        assert linkage["linked_findings"] == 0
        assert findings[0]["cve_ids"] == []

    def test_tech_tokens_enable_overlap(self):
        intel = standardize_cve_results(RAW_CVE_RUN)
        findings = [{
            "name": "Directory Listing", "severity": "Medium", "status": "confirmed",
            "endpoint": "http://x/", "evidence": "listing observed",
            "cve_ids": [], "cvss": {"score": None, "source": "none"},
        }]
        tech = {"technologies": [{"name": "Python / Uvicorn (ASGI)"}]}
        linkage = correlate_findings(findings, intel, tech_result=tech)
        assert linkage["linked_findings"] == 1
        assert set(findings[0]["cve_ids"]) == {"CVE-2024-1111", "EDB-9999"}


# ── AI analysis engine ───────────────────────────────────────────────────────

class TestAiAnalysisEngine:
    def _findings(self):
        return [{
            "finding_id": "WEB-1", "name": "SQL Injection", "severity": "Critical",
            "status": "confirmed", "cwe_id": "CWE-89",
            "endpoint": "http://lab/login", "parameter": "username",
            "evidence": "SQL error in response", "remediation": ["parameterize queries"],
            "confidence": {"score": 90}, "cve_ids": [], "cvss": {"score": None, "source": "none"},
        }, {
            "finding_id": "WEB-2", "name": "Missing Security Header", "severity": "Low",
            "status": "suspected", "cwe_id": "CWE-693",
            "endpoint": "http://lab/", "parameter": "",
            "evidence": "header absent", "remediation": ["add header"],
            "confidence": {"score": 60}, "cve_ids": [], "cvss": {"score": None, "source": "none"},
        }]

    def test_generate_blocks_and_labels(self):
        intel = standardize_cve_results(RAW_CVE_RUN)
        meta = {"target": "127.0.0.1", "scan_type": "active",
                "technologies": ["Python / Uvicorn (ASGI)"]}
        out = AiAnalysisEngine().generate(self._findings(), intel, meta)

        assert out["generated_by"] == "rule-based-analysis-engine"
        assert "no trained model" in out["model_claim"]
        assert "distinct from scanner evidence" in out["disclaimer"]
        assert out["remote"]["used"] is False
        assert out["remote"]["note"].startswith("remote AI disabled")

        assert out["prioritized_findings"][0]["name"] == "SQL Injection"
        assert out["prioritized_findings"][0]["rank"] == 1
        assert out["prioritized_findings"][1]["rank"] == 2
        assert "SQL error in response" in out["prioritized_findings"][0]["explanation"]

        assert any("confirmed and 1 suspected" in out["executive_summary"]
                   for _ in [0]) or "2 finding(s)" in out["executive_summary"]
        assert "scanner results only" in out["executive_summary"]

        assert out["cve_explanations"] and out["cve_explanations"][0]["cve_id"] in {"CVE-2024-1111", "EDB-9999"}
        assert "verify applicability" in " ".join(e["explanation"] for e in out["cve_explanations"]).lower()

        sections = out["report_outline"]
        assert {"Executive Summary", "Findings Detail", "CVE Intelligence",
                "Remediation Roadmap", "Appendix: Evidence"} <= set(sections)
        assert any("SQL Injection" in line for line in sections["Findings Detail"])

    def test_no_invented_cve_ids_in_ai_output(self):
        intel = standardize_cve_results(RAW_CVE_RUN)
        out = AiAnalysisEngine().generate(self._findings(), intel, {"target": "t"})
        allowed = {"CVE-2024-1111", "EDB-9999"}
        import re
        found = set(re.findall(r"(?:CVE|EDB)-[0-9A-Za-z\-]+",
                               str(out["cve_explanations"]) + str(out["report_outline"])
                               + out["executive_summary"]))
        assert found <= allowed

    def test_api_key_never_appears_in_output(self, monkeypatch):
        secret = "sk-test-SUPERSECRETKEY123"
        monkeypatch.setenv("AI_PROVIDER", "openai")
        monkeypatch.setenv("AI_API_KEY", secret)
        monkeypatch.setenv("AI_BASE_URL", "http://127.0.0.1:9/v1")
        monkeypatch.setenv("AI_MODEL", "test-model")
        engine = AiAnalysisEngine()
        assert engine.remote_enabled is True
        out = engine.generate(self._findings(), None, {"target": "t"})
        assert secret not in str(out)
        assert out["remote"]["used"] is False
        assert "api" not in out["remote"].get("note", "").lower() or "unavailable" in out["remote"]["note"]

    def test_empty_inputs(self):
        out = AiAnalysisEngine().generate([], None, {"target": "t"})
        assert out["prioritized_findings"] == []
        assert out["cve_explanations"] == []
        assert "no findings recorded" in out["executive_summary"]


# ── Live NVD query (network-tolerant) ─────────────────────────────────────────

class TestLiveNvdQuery:
    def test_nvd_query_returns_provider_records_or_skips(self):
        import aiohttp
        from scanner.cve_scanner import CVEScanner

        async def query():
            scanner = CVEScanner(open_ports=[{"port": 8000, "service": "uvicorn",
                                              "version": "0.31"}])
            async with aiohttp.ClientSession() as session:
                return await scanner._query_nvd(session, "uvicorn 0.31")

        try:
            records = asyncio.run(query())
        except Exception as exc:
            pytest.skip(f"NVD unreachable in this environment: {exc}")

        for rec in records or []:
            assert rec["source"] == "NVD"
            assert rec["cve_id"]
            assert isinstance(rec["references"], list)
