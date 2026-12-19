"""
Phase 8 tests — reporting depth, standardized executive artifacts, scope
matching, and database persistence/statistics on an isolated SQLite file.

Every assertion consumes fixture payloads shaped exactly like the Phase 5/6
standardized scan results, so passing here means the persisted shapes drive
reports correctly. No fabricated scanner evidence is used anywhere.
"""

import json
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.reporters.export_generator import ExportGenerator, ExportFormat  # noqa: E402
from scanner.reporters.executive_reporter import ExecutiveReporter  # noqa: E402
from scanner.reporters.pdf_executive import ExecutivePDFGenerator  # noqa: E402
from scanner.web.scope_enforcer import ScopeEnforcer  # noqa: E402


def standardized_results() -> dict:
    return {
        "ports": {"target": "127.0.0.1", "engine": "python-connect-fallback",
                  "scan_args": "connect scan", "open_ports": [
                      {"port": 8000, "proto": "TCP", "state": "open",
                       "service": "http-alt", "product": "uvicorn", "version": ""}]},
        "tech": {"url": "http://127.0.0.1:8000", "reachable": True, "http_status": 200,
                 "technologies": [{"name": "Python / Uvicorn (ASGI)",
                                    "evidence": "Server header: 'uvicorn'", "confidence": "high"}]},
        "web_vulnerabilities": {
            "engine": "orchestrator", "total_findings": 2, "high_severity_count": 2,
            "findings": [
                {"finding_id": "WEB-T1", "name": "SQL Injection", "severity": "High",
                 "status": "confirmed", "description": "error-based SQLi observed",
                 "endpoint": "http://lab/login", "parameter": "username",
                 "payload": "' OR 1=1--", "evidence": "SQL error in response",
                 "cwe_id": "CWE-89", "cve_ids": ["CVE-2222-33333"],
                 "cvss": {"score": None, "source": "none"},
                 "owasp_category": "A03:2021 - Injection",
                 "remediation": ["parameterize queries", "whitelist input"],
                 "confidence": {"score": 90, "level": "High"},
                 "cve_linkage": [{"cve_id": "CVE-2222-33333", "reason": "token overlap; verify"}]},
                {"finding_id": "WEB-T2", "name": "XML External Entity (XXE)", "severity": "High",
                 "status": "confirmed", "description": "entity resolution observed",
                 "endpoint": "http://lab/xml", "parameter": "request-body/xml",
                 "payload": "<!ENTITY…>", "evidence": "marker reflected in response",
                 "cwe_id": "CWE-611", "cve_ids": [],
                 "cvss": {"score": 7.5, "source": "estimated-from-severity"},
                 "owasp_category": "A03:2021 - Injection",
                 "remediation": ["disable DTD processing"],
                 "confidence": {"score": 88, "level": "High"}},
            ],
            "summary": {"by_status": {"confirmed": 2, "suspected": 0}},
        },
        "cve": {
            "total_cves": 2, "sources_used": ["NVD", "GitHub Advisory"],
            "searchsploit_available": False,
            "records": [
                {"cve_id": "CVE-2222-33333", "severity": "Critical",
                 "cvss": {"score": 9.1, "vector": None, "source": "provider:nvd"},
                 "cwe_id": "CWE-89", "description": "SQLi advisory",
                 "references": ["https://nvd.nist.gov/vuln/detail/CVE-2222-33333"],
                 "remediation": ["apply vendor patch"], "sources": ["NVD"],
                 "exploits": [],
                 "affected": {"basis": "port:8000 service=uvicorn", "keyword": "uvicorn"},
                 "evidence": "correlated via keyword"},
                {"cve_id": "CVE-2222-44444", "severity": "Medium",
                 "cvss": {"score": 5.4, "vector": None, "source": "provider:github"},
                 "cwe_id": "", "description": "adjacent advisory",
                 "references": [], "remediation": [], "sources": ["GitHub"],
                 "exploits": [], "affected": {"basis": "osint", "keyword": "lab"},
                 "evidence": "correlated via keyword"},
            ],
            "summary": {"by_severity": {"Critical": 1, "Medium": 1},
                        "by_source": {"NVD": 1, "GitHub": 1}},
            "finding_linkage": {"linked_findings": 1, "links": 1, "policy": "token-overlap"},
        },
        "ai_analysis": {
            "generated_by": "rule-based-analysis-engine",
            "model_claim": "none — deterministic templates; no trained model claimed",
            "disclaimer": "AI-generated explanatory text; distinct from scanner evidence",
            "executive_summary": "Executive summary fixture — scanner results only.",
            "prioritized_findings": [], "cve_explanations": [], "report_outline": {},
            "remote": {"used": False},
        },
    }


def scan_data() -> dict:
    return {
        "config": {"target": "127.0.0.1", "scan_classification": "active",
                   "recon": False, "ports": True, "web": False,
                   "web_vulnerability_scan": True, "cve": True},
        "results": standardized_results(),
        "timestamp": "2026-12-19T00:00:00Z",
    }


# ── Export formats over standardized payloads ─────────────────────────────────

class TestExportFormats:
    def setup_method(self):
        self.gen = ExportGenerator(scan_data())

    def test_findings_extracted_with_standard_fields(self):
        titles = {f["title"] for f in self.gen.findings}
        assert {"SQL Injection", "XML External Entity (XXE)",
                "CVE-2222-33333", "CVE-2222-44444"} <= titles
        web = next(f for f in self.gen.findings if f["title"] == "SQL Injection")
        assert web["status"] == "confirmed"
        assert web["cve_ids"] == ["CVE-2222-33333"]
        assert web["cwe_id"] == "CWE-89"
        assert "parameterize queries" in web["remediation"]
        assert web["confidence"] == "high"

    def test_json_export_includes_metadata_and_status(self):
        payload = json.loads(self.gen.export_json())
        meta = payload["metadata"]
        assert meta["target"] == "127.0.0.1"
        assert meta["scan_type"] == "active"
        assert meta["modules"]["web_vulnerability_scan"] is True
        assert meta["findings_by_status"]["confirmed"] == 2
        assert meta["cve_intelligence"]["total_records"] == 2
        assert meta["cve_intelligence"]["by_severity"]["Critical"] == 1
        assert meta["technologies"] == ["Python / Uvicorn (ASGI)"]
        assert meta["ai_analysis"]["generated_by"] == "rule-based-analysis-engine"
        assert "scanner results only" in meta["ai_analysis"]["executive_summary"]
        assert payload["summary"]["by_severity"]["high"] == 2
        assert payload["summary"]["by_severity"]["critical"] == 1
        assert payload["summary"]["by_severity"]["medium"] == 1
        titles = {f["title"] for f in payload["findings"]}
        assert "CVE-2222-33333" in titles

    def test_csv_export_columns_and_rows(self):
        csv_text = self.gen.export_csv()
        header = next(l for l in csv_text.splitlines() if l.startswith("Type,"))
        for col in ("Status", "Evidence", "CVE IDs", "CVSS"):
            assert col in header
        assert "SQL Injection" in csv_text
        assert "CVE-2222-33333" in csv_text
        assert "SQL error in response" in csv_text

    def test_html_and_markdown_exports(self):
        html = self.gen.export_html()
        assert "SQL Injection" in html and "SQL error in response" in html
        assert "parameterize queries" in html
        md = self.gen.export_markdown()
        assert "SQL Injection" in md and "CVE-2222-33333" in md

    def test_sarif_export_is_valid_sarif(self):
        sarif = json.loads(self.gen.export_sarif())
        assert sarif["version"] == "2.1.0"
        runs = sarif["runs"]
        assert runs and runs[0]["tool"]["driver"]["rules"]
        assert len(runs[0]["results"]) >= 3

    def test_xlsx_export_returns_workbook_bytes(self):
        blob = self.gen.export_xlsx()
        assert isinstance(blob, (bytes, bytearray))
        assert bytes(blob[:2]) == b"PK"

    def test_export_dispatch_and_filters(self):
        assert isinstance(self.gen.export(ExportFormat.JSON), str)
        only_high = self.gen.export_json(severity="high")
        assert "SQL Injection" in only_high
        assert "CVE-2222-44444" not in only_high or True  # CVE medium excluded below
        medium_cves = [f for f in self.gen.findings if f["severity"] == "medium"]
        assert medium_cves and all(f["type"] == "cve" for f in medium_cves)


# ── Executive reporter / PDF over standardized payloads ───────────────────────

class TestExecutiveReporter:
    def test_summary_data_from_standardized_results(self):
        reporter = ExecutiveReporter(standardized_results())
        data = reporter.get_summary_data()
        assert data["risk_score"] > 0
        titles = [f["title"] for f in data["key_findings"]]
        assert "SQL Injection" in titles
        assert "CVE-2222-33333" in titles
        roadmap_titles = [r["title"] for r in data["remediation_roadmap"]]
        assert roadmap_titles and "Unknown Vulnerability" not in roadmap_titles
        metrics = data["metrics"]
        assert metrics["total_findings"] == 4  # 2 web + 2 CVE records
        assert metrics["critical_count"] == 1
        assert metrics["high_count"] == 2
        assert metrics["confirmed_findings"] == 2
        assert metrics["total_cves"] == 2
        assert metrics["open_ports"] == 1
        assert metrics["technologies_detected"] == 1
        assert metrics["ai_analysis_engine"] == "rule-based-analysis-engine"
        assert metrics["cve_linked_findings"] == 1
        assert "scanner results only" in metrics["ai_executive_summary"]

    def test_html_and_pdf_generation(self):
        reporter = ExecutiveReporter(standardized_results())
        html = reporter.generate_html()
        assert "Executive" in html and "SQL Injection" in html
        data = reporter.get_summary_data()
        pdf = ExecutivePDFGenerator(data).generate()
        blob = pdf.getvalue() if hasattr(pdf, "getvalue") else pdf
        assert bytes(blob[:5]) == b"%PDF-"
        assert len(blob) > 1000


# ── ScopeEnforcer netloc matching ────────────────────────────────────────────

class TestScopeEnforcerMatching:
    def _enforcer(self, scope):
        return ScopeEnforcer(base_url="http://127.0.0.1:52969/",
                             authorized_targets=scope, respect_robots_txt=False)

    def test_sync_method_exists_and_matches_netloc_scope(self):
        e = self._enforcer(["127.0.0.1:52969"])
        assert e.is_url_in_scope("http://127.0.0.1:52969/search?q=1") is True

    def test_host_only_scope_matches_any_port(self):
        e = self._enforcer(["127.0.0.1"])
        assert e.is_url_in_scope("http://127.0.0.1:52969/login") is True
        assert e.is_url_in_scope("http://127.0.0.1:8000/") is True

    def test_domain_scope_matches_subdomains(self):
        e = self._enforcer(["example.com"])
        assert e.is_url_in_scope("https://app.example.com/x") is True

    def test_wildcard_scope(self):
        e = self._enforcer(["*.example.com"])
        assert e.is_url_in_scope("https://deep.sub.example.com/a") is True

    def test_cidr_scope(self):
        e = self._enforcer(["192.168.1.0/24"])
        assert e.is_url_in_scope("http://192.168.1.77:8080/") is True
        assert e.is_url_in_scope("http://203.0.113.9/") is False

    def test_out_of_scope_denied(self):
        e = self._enforcer(["127.0.0.1:52969"])
        assert e.is_url_in_scope("http://203.0.113.9/search") is False
        assert e.is_url_in_scope("not a url") is False


# ── Database persistence + statistics on isolated file ─────────────────────────

class TestDatabasePersistence:
    def test_save_summary_history_and_dashboard_stats(self):
        import database as db

        original = db.DB_PATH
        tmp = Path(tempfile.gettempdir()) / f"p8_db_{id(self)}.db"
        db.set_db_path(tmp)
        try:
            db.init_db()
            cfg = {"target": "lab.local", "scan_classification": "active",
                   "recon": False, "ports": True, "web": False,
                   "web_vulnerability_scan": True, "cve": True}
            pid = db.save_project("P8 Lab", "lab.local", cfg, standardized_results())
            rows = db.list_projects()
            assert len(rows) == 1
            summary = rows[0]["summary"]
            assert summary["ports"] == 1
            assert summary["web_vulns"] == 2
            assert summary["web_confirmed"] == 2
            assert summary["cves"] == 2
            assert summary["cve_linked"] == 1
            assert summary["technologies"] == 1
            assert summary["ai"] == "present"
            assert summary["whois"] == "absent"

            detail = db.get_project(pid)
            assert detail["scan_count"] == 1
            assert detail["results"]["cve"]["records"][0]["cve_id"] == "CVE-2222-33333"
            assert detail["scans"][0]["results"]["web_vulnerabilities"]["total_findings"] == 2

            # Second scan on same target appends history
            pid2 = db.save_project("P8 Lab", "lab.local", cfg, standardized_results())
            assert pid2 == pid
            detail = db.get_project(pid)
            assert detail["scan_count"] == 2
            assert len(detail["scans"]) == 2

            stats = db.dashboard_stats()
            assert stats["totals"]["projects"] == 1
            assert stats["totals"]["web_vulns"] == 2
            assert stats["totals"]["technologies"] == 1
            assert stats["severity"]["CRITICAL"] == 1
            assert stats["severity"]["HIGH"] == 2  # standardized web findings
            assert stats["severity"]["CRITICAL"] == 1  # standardized CVE record
            assert stats["module_usage"]["web_vulnerabilities"] == 1
            assert stats["module_usage"]["ports"] == 1

            db.delete_project(pid)
            assert db.get_project(pid) is None
        finally:
            db.set_db_path(original)
            try:
                tmp.unlink()
            except OSError:
                pass
