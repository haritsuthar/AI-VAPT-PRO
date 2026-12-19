"""
AI-assisted vulnerability analysis layer.

Honesty contract:
  * The default engine is a deterministic, rule-based analysis over scanner
    output. It is labelled "rule-based-analysis-engine" and explicitly states
    that no trained model is claimed.
  * Every generated block carries a disclaimer separating AI-generated
    explanatory text from scanner evidence.
  * An optional remote LLM provider can be enabled purely via environment
    variables (AI_PROVIDER/AI_API_KEY/AI_BASE_URL/AI_MODEL). The API key is
    never written into outputs, logs, or error text; remote failure silently
    falls back to the deterministic engine.
  * No CVE id, CVSS number, CWE id, or severity is ever produced here — those
    come exclusively from the CVE intelligence and scanner layers.
"""

import json
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_SEV_WEIGHT = {"Critical": 40, "High": 30, "Medium": 20, "Low": 10, "N/A": 5, "Info": 5}

_CWE_LABELS = {
    "CWE-79": "client-side script injection (XSS)",
    "CWE-89": "SQL injection",
    "CWE-22": "path traversal / local file inclusion",
    "CWE-352": "cross-site request forgery",
    "CWE-918": "server-side request forgery",
    "CWE-639": "insecure direct object references / authorization gaps",
    "CWE-434": "unrestricted file upload",
    "CWE-611": "XML external entity injection",
    "CWE-601": "open redirect",
    "CWE-693": "missing protective header or control",
    "CWE-287": "authentication weakness",
    "CWE-77": "command injection",
    "CWE-943": "NoSQL injection",
    "CWE-90": "LDAP injection",
    "CWE-16": "security misconfiguration",
    "CWE-200": "information exposure",
}


class AiAnalysisEngine:
    """Deterministic analysis core with optional remote LLM augmentation."""

    DISCLAIMER = (
        "AI-generated explanatory text produced by a rule-based analysis engine. "
        "It is distinct from scanner evidence: every factual claim traces back to "
        "the finding or CVE record it references."
    )

    def __init__(self):
        self.api_key = os.environ.get("AI_API_KEY", "")
        self.provider = os.environ.get("AI_PROVIDER", "").strip().lower()
        self.model = os.environ.get("AI_MODEL", "").strip()
        self.base_url = os.environ.get("AI_BASE_URL", "").strip().rstrip("/")
        self.remote_enabled = bool(self.provider and self.api_key and self.base_url and self.model)

    # ── deterministic core ───────────────────────────────────────────────────

    @staticmethod
    def _priority_score(f: Dict[str, Any]) -> float:
        score = float(_SEV_WEIGHT.get(f.get("severity"), 5))
        conf = f.get("confidence") or {}
        try:
            score += float(conf.get("score", 50)) * 0.3
        except (TypeError, ValueError):
            score += 15.0
        cvss = (f.get("cvss") or {}).get("score")
        if isinstance(cvss, (int, float)):
            score += float(cvss) * 1.5
        if f.get("status") == "confirmed":
            score += 10.0
        if f.get("cve_ids"):
            score += 5.0
        return round(score, 1)

    def explain_finding(self, f: Dict[str, Any]) -> Dict[str, Any]:
        name = f.get("name", "Unknown finding")
        severity = f.get("severity", "N/A")
        status = f.get("status", "suspected")
        cwe = f.get("cwe_id", "")
        endpoint = f.get("endpoint") or f.get("url") or "an unspecified endpoint"
        param = f.get("parameter") or "no specific parameter"
        evidence = (f.get("evidence") or "").strip() or "no evidence string recorded"

        cwe_phrase = f" ({_CWE_LABELS.get(cwe, cwe or 'uncatalogued weakness class')})" if cwe else ""
        explanation = (
            f"The scan classified this issue as {name}{cwe_phrase} with {severity} severity, "
            f"marked {status} based on the recorded evidence: \"{evidence[:160]}\". "
            f"It was observed at {endpoint} involving {param}. "
            f"Exploitability depends on the surrounding application context, so the "
            "verification steps recorded with the finding should be replayed before remediation is signed off."
        )
        tips = list(f.get("remediation") or [])[:3]
        remediation_summary = (
            "; ".join(tips) if tips
            else "Apply the remediation guidance attached to the finding record."
        )
        return {
            "finding_id": f.get("finding_id", ""),
            "name": name,
            "severity": severity,
            "status": status,
            "cwe_id": cwe,
            "priority_score": self._priority_score(f),
            "explanation": explanation,
            "remediation_summary": remediation_summary,
            "verification_steps": list(f.get("verification_steps") or [])[:4],
        }

    def prioritize(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        explanations = [self.explain_finding(f) for f in findings or []]
        explanations.sort(key=lambda e: e["priority_score"], reverse=True)
        for rank, e in enumerate(explanations, start=1):
            e["rank"] = rank
        return explanations

    def explain_cve(self, rec: Dict[str, Any]) -> Dict[str, Any]:
        cid = rec.get("cve_id", "")
        cvss = rec.get("cvss") or {}
        affected = rec.get("affected") or {}
        refs = list(rec.get("references") or [])[:3]
        lines = [
            f"{cid} is recorded with severity {rec.get('severity', 'N/A')}"
            + (f" and CVSS {cvss.get('score')} (source: {cvss.get('source')})"
               if isinstance(cvss.get("score"), (int, float)) else " (no CVSS score available)"),
        ]
        if rec.get("cwe_id"):
            lines.append(f"Weakness class: {rec['cwe_id']} — "
                         f"{_CWE_LABELS.get(rec['cwe_id'], 'see the CWE entry for details')}.")
        desc = (rec.get("description") or "").strip()
        if desc:
            lines.append(f"Advisory summary (verbatim, truncated): {desc[:220]}")
        if affected.get("keyword"):
            lines.append(f"Correlated to this scan through lookup basis: "
                         f"{affected.get('basis', '')} (keyword '{affected['keyword']}'); "
                         "confirm the affected component and version match the target before acting.")
        if refs:
            lines.append("Reference links: " + " | ".join(refs))
        lines.append("Verify applicability: match the affected component and version "
                     "against the target inventory before acting on this advisory.")
        return {
            "cve_id": cid,
            "explanation": "\n".join(lines),
            "references": refs,
            "verify_applicability": True,
        }

    def executive_summary(self, scan_meta: Dict[str, Any],
                          findings: List[Dict[str, Any]],
                          intel: Optional[Dict[str, Any]]) -> str:
        target = scan_meta.get("target", "the assessed target")
        by_sev: Dict[str, int] = {}
        confirmed = suspected = 0
        for f in findings or []:
            by_sev[f.get("severity", "N/A")] = by_sev.get(f.get("severity", "N/A"), 0) + 1
            if f.get("status") == "confirmed":
                confirmed += 1
            else:
                suspected += 1

        top = self.prioritize(findings or [])[:3]
        top_names = ", ".join(f"{e['name']} ({e['severity']})" for e in top) or "no findings recorded"

        cve_total = (intel or {}).get("total_cves", 0)
        cve_sev = (intel or {}).get("summary", {}).get("by_severity", {})
        cve_phrase = (
            f"CVE intelligence correlated {cve_total} advisory record(s)"
            + (f" ({', '.join(f'{k}:{v}' for k, v in sorted(cve_sev.items()))})" if cve_sev else "")
            + "; each requires applicability verification against the deployed versions."
        ) if intel else "CVE intelligence was not requested for this scan."

        tech = scan_meta.get("technologies") or []
        tech_phrase = (
            "Technology fingerprinting observed: " + ", ".join(tech)
            if tech else "No technology fingerprint was captured."
        )

        return (
            f"Executive summary for {target} (scan type: {scan_meta.get('scan_type', 'unspecified')}, "
            f"generated {datetime.now(timezone.utc).isoformat()}):\n"
            f"- Web scanning recorded {len(findings or [])} finding(s): "
            f"{confirmed} confirmed and {suspected} suspected"
            + (f" ({', '.join(f'{k}:{v}' for k, v in sorted(by_sev.items()))})" if by_sev else "") + ".\n"
            f"- Highest-priority items: {top_names}.\n"
            f"- {cve_phrase}\n"
            f"- {tech_phrase}\n"
            "- Basis: scanner results only; this narrative adds interpretation, not new facts."
        )

    def report_outline(self, findings: List[Dict[str, Any]],
                       intel: Optional[Dict[str, Any]]) -> Dict[str, List[str]]:
        prioritized = self.prioritize(findings or [])
        outline = {
            "Executive Summary": ["Use the generated executive_summary text."],
            "Scope and Method": [
                "List the authorized target, scan classification, and enabled modules from the scan config.",
                "State that active scanning was gated by the target authorization policy.",
            ],
            "Findings Detail": [
                f"{e['rank']}. {e['name']} — {e['severity']} / {e['status']} ({e['finding_id']})"
                for e in prioritized
            ] or ["No web findings were recorded."],
            "CVE Intelligence": [
                f"{r['cve_id']} — severity {r.get('severity', 'N/A')}"
                for r in (intel or {}).get("records", [])
            ] or ["No CVE records were correlated for this scan."],
            "Remediation Roadmap": [
                f"Priority {e['rank']}: {e['remediation_summary']}"
                for e in prioritized[:10]
            ],
            "Appendix: Evidence": [
                "Attach per-finding evidence strings, payloads, and response snippets from the stored results.",
                "Attach CVE record evidence strings describing the correlation basis.",
            ],
        }
        return outline

    # ── optional remote augmentation ────────────────────────────────────────

    def _remote_augment(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if not self.remote_enabled:
            return {"used": False,
                    "note": "remote AI disabled — deterministic analysis only"}
        try:
            import requests
            slim = {
                "target": payload.get("scan_meta", {}).get("target", ""),
                "findings": [
                    {k: f.get(k) for k in ("name", "severity", "status", "cwe_id", "endpoint")}
                    for f in (payload.get("findings") or [])[:15]
                ],
                "cve_ids": [r.get("cve_id") for r in (payload.get("intel_records") or [])[:15]],
            }
            resp = requests.post(
                f"{self.base_url}/chat/completions",
                headers={"Authorization": f"Bearer {self.api_key}"},
                json={
                    "model": self.model,
                    "messages": [
                        {"role": "system", "content": "You are a security report editor. Use only the supplied data; never invent CVEs, CVSS, or severities."},
                        {"role": "user", "content": json.dumps(slim)},
                    ],
                },
                timeout=20,
            )
            if resp.status_code != 200:
                return {"used": False,
                        "note": "remote AI unavailable — deterministic analysis used"}
            text = (resp.json().get("choices") or [{}])[0].get("message", {}).get("content", "")
            return {"used": bool(text), "model": self.model,
                    "excerpt": (text or "")[:400]}
        except Exception:
            # Deliberately generic: never surface headers or the API key.
            return {"used": False,
                    "note": "remote AI unavailable — deterministic analysis used"}

    # ── entrypoint ──────────────────────────────────────────────────────────

    def generate(self, findings: List[Dict[str, Any]],
                 intel: Optional[Dict[str, Any]],
                 scan_meta: Dict[str, Any]) -> Dict[str, Any]:
        findings = findings or []
        prioritized = self.prioritize(findings)
        cve_explanations = [self.explain_cve(r) for r in (intel or {}).get("records", [])][:20]
        return {
            "generated_by": "rule-based-analysis-engine",
            "model_claim": "none — deterministic templates over scanner output; no trained model is claimed",
            "disclaimer": self.DISCLAIMER,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "executive_summary": self.executive_summary(scan_meta, findings, intel),
            "prioritized_findings": prioritized,
            "cve_explanations": cve_explanations,
            "report_outline": self.report_outline(findings, intel),
            "remote": self._remote_augment({
                "scan_meta": scan_meta,
                "findings": findings,
                "intel_records": (intel or {}).get("records", []),
            }),
        }
