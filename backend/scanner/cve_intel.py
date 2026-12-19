"""
CVE intelligence normalization and finding correlation.

Responsibilities:
  * Convert raw CVEScanner output (NVD/CIRCL/GitHub/ExploitDB records grouped
    by lookup basis) into standardized CVE records with: cve_id, source(s),
    normalized severity, CVSS block carrying provenance (provider-labelled),
    CWE id when the advisory text actually states one, canonical reference
    links, remediation pointers drawn strictly from advisory references, the
    lookup basis that produced the record, and an evidence string describing
    how the record was correlated.
  * Correlate standardized CVE records with standardized web findings. A CVE
    is linked to a finding only when a product token from the CVE's lookup
    basis (or a technology-fingerprint token) literally appears in the
    finding's own context text. Every link carries a "verify applicability"
    reason, and CVSS copied onto a finding is labelled "cve-correlated" so it
    is never mistaken for a directly scanner-measured score.

Nothing here invents CVE identifiers, CVSS numbers, CWE ids, or remediation
specifics: absent upstream fields stay absent/empty.
"""

import re
from typing import Any, Dict, Iterable, List, Optional

_CWE_RE = re.compile(r"CWE-\d{1,5}")

_SEVERITY_MAP = {
    "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
    "LOW": "Low", "N/A": "N/A", "": "N/A",
}

_PROVIDER_PRIORITY = ["nvd", "circl", "github", "exploitdb"]

_GENERIC_TOKENS = {
    "http", "https", "server", "service", "version", "unknown", "port",
    "domain", "osint", "org", "the", "and", "with", "for", "api", "web",
}


def parse_nvd_record(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Parse one NVD 2.0 `vulnerabilities[]` entry into the standardized CVE
    record shape (used by tests and available for deeper NVD parsing later).
    Returns None when the entry carries no CVE id.
    """
    cve = item.get("cve", {}) or {}
    cid = cve.get("id", "")
    if not cid:
        return None

    description = next(
        (d.get("value", "") for d in cve.get("descriptions", [])
         if d.get("lang") == "en"), "")

    score: Optional[float] = None
    vector: Optional[str] = None
    severity = "N/A"
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = cve.get("metrics", {}).get(key) or []
        if not metrics:
            continue
        data = metrics[0].get("cvssData", {}) or {}
        raw = data.get("baseScore")
        if isinstance(raw, (int, float)):
            score = float(raw)
        vector = data.get("vectorString") or metrics[0].get("vectorString") or None
        severity = (data.get("baseSeverity") or metrics[0].get("baseSeverity") or "N/A").upper()
        break

    cwe_id = ""
    for weakness in cve.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            value = desc.get("value", "")
            if value.startswith("CWE-"):
                cwe_id = value
                break
        if cwe_id:
            break

    references = [r.get("url", "") for r in cve.get("references", []) if r.get("url")]

    return {
        "cve_id": cid,
        "description": description[:300],
        "severity": _SEVERITY_MAP.get(severity, "N/A"),
        "cvss": {"score": score, "vector": vector,
                 "source": "provider:nvd" if score is not None else "none"},
        "cwe_id": cwe_id,
        "references": references[:8],
        "source": "NVD",
        "exploits": [],
    }


def _score_provider(source_text: str) -> Optional[str]:
    tokens = [s.strip().lower() for s in str(source_text).split(",")]
    for pref in _PROVIDER_PRIORITY:
        for tok in tokens:
            if tok and pref in tok:
                return pref.split(":")[0]
    return tokens[0] if tokens and tokens[0] else None


def _normalize_record(raw: Dict[str, Any], basis: Dict[str, Any]) -> Dict[str, Any]:
    cid = str(raw.get("cve_id", "") or raw.get("id", ""))
    source_text = str(raw.get("source", "") or "unknown")

    raw_score = raw.get("score", raw.get("cvss_score", "N/A"))
    score: Optional[float] = None
    try:
        if raw_score not in (None, "", "N/A", "n/a"):
            score = float(raw_score)
    except (TypeError, ValueError):
        score = None

    provider = _score_provider(source_text)
    references = [str(r) for r in (raw.get("references") or []) if str(r).startswith(("http://", "https://"))]
    if cid.upper().startswith("CVE-"):
        canonical = f"https://nvd.nist.gov/vuln/detail/{cid}"
        if canonical not in references:
            references.insert(0, canonical)

    desc = str(raw.get("description", "") or "")
    cwe_match = _CWE_RE.search(desc)
    cwe_id = cwe_match.group(0) if cwe_match else ""

    severity_raw = str(raw.get("severity", "") or "").upper()
    severity = _SEVERITY_MAP.get(severity_raw, "N/A")
    if score is not None and severity == "N/A":
        severity = ("Critical" if score >= 9 else "High" if score >= 7
                    else "Medium" if score >= 4 else "Low")

    return {
        "cve_id": cid,
        "description": desc[:300],
        "severity": severity,
        "cvss": {
            "score": score,
            "vector": raw.get("vector") or None,
            "source": f"provider:{provider}" if (score is not None and provider) else "none",
        },
        "cwe_id": cwe_id,
        "references": references[:8],
        "remediation": [
            "Apply the vendor-supplied patch or upgrade referenced in the advisory links.",
            "Confirm the affected component/version matches your deployment before acting.",
        ],
        "remediation_source": "advisory-references",
        "sources": [s.strip() for s in source_text.split(",") if s.strip()],
        "exploits": [str(e) for e in (raw.get("exploits") or [])][:6],
        "affected": {
            "basis": basis.get("basis", ""),
            "keyword": basis.get("keyword", ""),
            "port": basis.get("port"),
            "service": basis.get("service"),
            "version": basis.get("version"),
        },
        "evidence": (
            f"Correlated via advisory lookup keyword '{basis.get('keyword', '')}' "
            f"(basis: {basis.get('basis', 'unknown')}). Applicability to the target "
            "must be verified against the affected-version details."
        ),
    }


def standardize_cve_results(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Normalize CVEScanner.run() output into the persisted payload."""
    raw = raw or {}
    correlations_out: List[Dict[str, Any]] = []
    records: Dict[str, Dict[str, Any]] = {}

    for corr in raw.get("correlations", []) or []:
        if corr.get("source") in ("osint_domain", "osint_org"):
            basis = {"basis": f"osint:{corr.get('source', '')}",
                     "keyword": corr.get("keyword", "")}
        else:
            basis = {
                "basis": f"port:{corr.get('port', '?')} service={corr.get('service', '')} "
                         f"version={corr.get('version', '') or 'unspecified'}",
                "keyword": f"{corr.get('service', '')} {corr.get('version', '')}".strip(),
                "port": corr.get("port"),
                "service": corr.get("service"),
                "version": corr.get("version"),
            }
        normalized_records = []
        for item in corr.get("cves", []) or []:
            rec = _normalize_record(item, basis)
            if not rec["cve_id"]:
                continue
            normalized_records.append(rec)
            existing = records.get(rec["cve_id"])
            if existing is None:
                records[rec["cve_id"]] = rec
            else:
                merged_sources = list(dict.fromkeys(existing["sources"] + rec["sources"]))
                existing["sources"] = merged_sources
                merged_refs = list(dict.fromkeys(existing["references"] + rec["references"]))
                existing["references"] = merged_refs[:8]
                merged_expl = list(dict.fromkeys(existing["exploits"] + rec["exploits"]))
                existing["exploits"] = merged_expl[:6]
                if existing["cvss"]["score"] is None and rec["cvss"]["score"] is not None:
                    existing["cvss"] = rec["cvss"]

        correlations_out.append({**basis, "records": normalized_records})

    record_list = list(records.values())
    by_severity: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    for r in record_list:
        by_severity[r["severity"]] = by_severity.get(r["severity"], 0) + 1
        for s in r["sources"]:
            key = s.split()[0] if s else "unknown"
            by_source[key] = by_source.get(key, 0) + 1

    return {
        "correlations": correlations_out,
        "records": record_list,
        "total_cves": len(record_list),
        "sources_used": raw.get("sources_used", []),
        "searchsploit_available": bool(raw.get("searchsploit_available", False)),
        "summary": {"by_severity": by_severity, "by_source": by_source},
    }


# ── Finding ↔ CVE correlation ───────────────────────────────────────────────

def _tokens_from_text(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9.\-_]{3,}", str(text).lower())
    return {w.strip(".-_") for w in words
            if w.strip(".-_")
            and not w.strip(".-_").isdigit()  # port/host numbers never justify a link
            and w.strip(".-_") not in _GENERIC_TOKENS}


def correlate_findings(findings: Iterable[Dict[str, Any]],
                       intel_payload: Optional[Dict[str, Any]],
                       tech_result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Link CVE records to findings on literal product-token overlap.

    A link is created only when a token drawn from the CVE's lookup basis
    (or from the technology fingerprint) appears verbatim in the finding's
    own context text. Links are advisory: each carries a verify-applicability
    reason, and any CVSS copied onto the finding is labelled
    "cve-correlated".
    """
    records = (intel_payload or {}).get("records", []) or []
    if not records or not findings:
        return {"linked_findings": 0, "links": 0, "tokens": []}

    tech_tokens: set[str] = set()
    for tech in (tech_result or {}).get("technologies", []) or []:
        tech_tokens |= _tokens_from_text(tech.get("name", ""))

    record_tokens: Dict[str, set[str]] = {}
    for rec in records:
        basis_text = " ".join(str(v) for v in rec["affected"].values() if v)
        # Only tokens from the CVE's own lookup basis may create links —
        # advisory prose is deliberately excluded to avoid spurious matches.
        record_tokens[rec["cve_id"]] = _tokens_from_text(basis_text)

    linked = 0
    links = 0
    used_tokens: set[str] = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        context = " ".join(str(finding.get(k, "")) for k in
                           ("name", "description", "evidence", "endpoint", "url"))
        finding_tokens = _tokens_from_text(context) | tech_tokens
        if not finding_tokens:
            continue

        matches: List[Dict[str, Any]] = []
        for rec in records:
            overlap = record_tokens[rec["cve_id"]] & finding_tokens
            if not overlap:
                continue
            token = sorted(overlap)[0]
            matches.append({
                "cve_id": rec["cve_id"],
                "reason": (f"product token '{token}' appears in the finding context and in "
                           "the CVE lookup basis; verify affected-version applicability"),
                "cvss": rec["cvss"],
            })
        matches = matches[:3]
        if not matches:
            continue

        linked += 1
        existing_ids = set(finding.get("cve_ids") or [])
        linkage = list(finding.get("cve_linkage") or [])
        for m in matches:
            links += 1
            used_tokens.add(m["reason"].split("'")[1] if "'" in m["reason"] else "")
            if m["cve_id"] not in existing_ids:
                existing_ids.add(m["cve_id"])
                finding.setdefault("cve_ids", []).append(m["cve_id"])
            linkage.append({"cve_id": m["cve_id"], "reason": m["reason"]})
            if finding.get("cvss", {}).get("score") is None and m["cvss"].get("score") is not None:
                finding["cvss"] = {
                    "score": m["cvss"]["score"],
                    "vector": m["cvss"].get("vector"),
                    "source": "cve-correlated",
                }
        finding["cve_linkage"] = linkage

    return {
        "linked_findings": linked,
        "links": links,
        "tokens": sorted(t for t in used_tokens if t),
        "policy": "token-overlap correlation only; every link requires applicability verification",
    }
