"""
Finding normalizer — converts every web-engine output into one standardized
schema before persistence or API emission.

Guarantees:
  * Each finding carries: name, severity, description, endpoint, evidence,
    CWE mapping, remediation list, OWASP category, confidence, and an
    explicit `status` of "confirmed" or "suspected".
  * CVSS is never invented: `cvss` is {"score": None, "source": "none"}
    unless a scanner-supplied score exists, in which case its provenance is
    labelled "estimated-from-severity". Real NVD CVSS arrives only via CVE
    correlation (Phase 6), which will set source "nvd".
  * CVE linkage starts as an empty list; only Phase 6 populates it with
    verified identifiers.
  * The shared false-positive pattern database is applied; findings it flags
    are downgraded to "suspected" with their confidence reduced and the
    pattern reason recorded — never silently deleted.
"""

import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .vulnerability_classifier import VulnerabilityClassifier

logger = logging.getLogger(__name__)

# Alias → canonical classifier key
CANONICAL_TYPE = {
    "SQL Injection (Form)": "SQL Injection",
    "Header Injection (SQLi)": "SQL Injection",
    "Reflected XSS": "Cross-Site Scripting",
    "Reflected XSS (Form)": "Cross-Site Scripting",
    "Stored XSS": "Cross-Site Scripting",
    "DOM-based XSS": "Cross-Site Scripting",
    "Path Traversal / Local File Inclusion": "Path Traversal",
    "Command Injection": "Command Injection",
    "NoSQL Injection": "NoSQL Injection",
    "LDAP Injection": "LDAP Injection",
}

_SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

# Deterministic confidence baselines for the simple scanner's response-evidenced
# detections (every one is backed by an actual HTTP response the module observed).
_SIMPLE_CONFIDENCE = {
    "SQL Injection": (90, "High"),
    "Cross-Site Scripting": (88, "High"),
    "Path Traversal": (92, "High"),
    "Open Redirect": (82, "High"),
    "Missing Security Header": (94, "High"),
}

_fp_db = None


def _get_fp_db():
    global _fp_db
    if _fp_db is None:
        try:
            from scanner.web.fp_pattern_database import FalsePositivePatternDB
            _fp_db = FalsePositivePatternDB()
        except Exception as exc:  # never let FP tooling break a scan
            logger.debug(f"FP pattern DB unavailable: {exc}")
            _fp_db = False
    return _fp_db or None


def _level(score: int) -> str:
    if score >= 80:
        return "High"
    if score >= 70:
        return "Medium"
    return "Low"


def _finding_id(name: str, endpoint: str, parameter: str) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    digest = hashlib.md5(f"{name}|{endpoint}|{parameter}|{stamp}".encode()).hexdigest()[:8]
    return f"WEB-{stamp}-{digest}"


def _apply_fp_filter(finding: Dict[str, Any]) -> Dict[str, Any]:
    db = _get_fp_db()
    if db is None:
        return finding
    try:
        is_fp, reason, _matched = db.check_finding_against_patterns(finding)
        if is_fp:
            conf = finding["confidence"]
            conf["score"] = max(30, int(conf["score"] * 0.6))
            conf["level"] = _level(conf["score"])
            finding["status"] = "suspected"
            finding["fp_note"] = reason
    except Exception as exc:
        logger.debug(f"FP pattern check failed: {exc}")
    return finding


def _base_template(raw: Dict[str, Any], canonical: str, module: str) -> Dict[str, Any]:
    severity = str(raw.get("severity", "Medium")).strip().title()
    if severity not in _SEVERITY_ORDER:
        severity = "Medium"
    classification = VulnerabilityClassifier.classify(canonical)
    return {
        "finding_id": raw.get("finding_id") or _finding_id(
            canonical, raw.get("url") or raw.get("endpoint") or "",
            raw.get("parameter") or ""),
        "name": canonical,
        "type": canonical,
        "severity": severity,
        "description": raw.get("description") or raw.get("evidence") or canonical,
        "endpoint": raw.get("endpoint") or raw.get("url") or "",
        "url": raw.get("url") or raw.get("endpoint") or "",
        "method": raw.get("method", "GET"),
        "parameter": raw.get("parameter") or "",
        "payload": (raw.get("payload") or "")[:300],
        "evidence": raw.get("evidence") or raw.get("response_snippet") or "",
        "response_snippet": (raw.get("response_snippet") or "")[:200],
        "cwe_id": raw.get("cwe_id") or classification["cwe_id"],
        "cve_ids": list(raw.get("cve_ids") or []),
        "cvss": _cvss_block(raw),
        "owasp_category": raw.get("owasp_category") or classification["owasp_category"],
        "remediation": raw.get("remediation_tips")
        or raw.get("remediation")
        or VulnerabilityClassifier.get_remediation_tips(canonical),
        "compliance_impact": raw.get("compliance_impact")
        or VulnerabilityClassifier.get_compliance_impact(canonical),
        "module": raw.get("module") or module,
        "detection_methods": list(raw.get("detection_methods") or []),
        "verification_steps": list(raw.get("verification_steps") or []),
        "verification_hints": raw.get("verification_hints") or {},
        "timestamp": raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
    }


def _cvss_block(raw: Dict[str, Any]) -> Dict[str, Any]:
    score = raw.get("cvss_score")
    if isinstance(score, (int, float)) and score > 0:
        return {"score": float(score), "source": "estimated-from-severity"}
    return {"score": None, "source": "none"}


# ── engine-specific converters ──────────────────────────────────────────────

def normalize_simple_findings(findings: List[Dict[str, Any]],
                              module: str = "web-simple") -> List[Dict[str, Any]]:
    """Normalize `scanner/web_scanner.py` findings (SQLi/XSS/redirect/traversal/headers)."""
    out: List[Dict[str, Any]] = []
    for raw in findings or []:
        raw_type = raw.get("type", "Other")
        canonical = CANONICAL_TYPE.get(raw_type, raw_type)
        finding = _base_template(raw, canonical, module)

        score, level = _SIMPLE_CONFIDENCE.get(canonical, (80, "High"))
        status = raw.get("status") or "confirmed"  # every simple finding is response-evidenced
        finding["status"] = status
        finding["confidence"] = {
            "score": score,
            "level": level,
            "false_positive_risk": raw.get("false_positive_risk", 0.10),
        }
        out.append(_apply_fp_filter(finding))
    return out


def normalize_orchestrator_findings(findings: List[Dict[str, Any]],
                                    module: str = "web-orchestrator") -> List[Dict[str, Any]]:
    """Normalize aggregated orchestrator findings (already CWE/CVSS-enriched dataclass dumps)."""
    out: List[Dict[str, Any]] = []
    for raw in findings or []:
        raw_type = raw.get("type", "Other")
        canonical = CANONICAL_TYPE.get(raw_type, raw_type)
        finding = _base_template(raw, canonical, module)

        score = int(raw.get("confidence_score", 50) or 50)
        fp_risk = raw.get("false_positive_risk", 0.5)
        status = raw.get("status")
        if not status:
            try:
                fp_risk_val = float(fp_risk)
            except (TypeError, ValueError):
                fp_risk_val = 0.5
            status = "confirmed" if score >= 75 and fp_risk_val <= 0.30 else "suspected"

        finding["status"] = status
        finding["confidence"] = {
            "score": score,
            "level": raw.get("confidence_level") or _level(score),
            "false_positive_risk": fp_risk,
        }
        finding["reproducible"] = bool(raw.get("reproducible", True))
        finding["fingerprint"] = raw.get("fingerprint", "")
        out.append(_apply_fp_filter(finding))
    return out


# ── summary / public entrypoints ─────────────────────────────────────────────

def _summarize(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_severity = {s: 0 for s in _SEVERITY_ORDER}
    by_status = {"confirmed": 0, "suspected": 0}
    by_type: Dict[str, int] = {}
    by_owasp: Dict[str, int] = {}
    for f in findings:
        by_severity[f["severity"]] += 1
        by_status[f["status"]] += 1
        by_type[f["name"]] = by_type.get(f["name"], 0) + 1
        by_owasp[f["owasp_category"]] = by_owasp.get(f["owasp_category"], 0) + 1
    return {
        "by_severity": {k: v for k, v in by_severity.items() if v},
        "by_status": by_status,
        "by_type": by_type,
        "by_owasp": by_owasp,
    }


def standardize_web_results(raw: Optional[Dict[str, Any]], engine: str) -> Dict[str, Any]:
    """
    Convert either engine's raw output into the canonical persisted payload.

    engine: "simple" (scanner/web_scanner.py) or "orchestrator" (web_scanner_orchestrator.py)
    """
    raw = raw or {}
    if engine == "simple":
        findings = normalize_simple_findings(raw.get("findings", []))
        payload = {
            "engine": "simple",
            "target": raw.get("target", ""),
            "findings": findings,
            "total": len(findings),
            "total_findings": len(findings),
            "high_severity_count": sum(1 for f in findings if f["severity"] in ("Critical", "High")),
            "summary": _summarize(findings),
        }
        return payload

    findings = normalize_orchestrator_findings(raw.get("findings", []))
    return {
        "engine": "orchestrator",
        "target": (raw.get("metadata") or {}).get("target_url", ""),
        "findings": findings,
        "total_findings": len(findings),
        "high_severity_count": sum(1 for f in findings if f["severity"] in ("Critical", "High")),
        "summary": _summarize(findings),
        "scan_statistics": raw.get("statistics", {}),
        "scan_metadata": raw.get("metadata", {}),
    }
