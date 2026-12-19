"""
Phase 6 live execution evidence — CVE intelligence + AI-assisted analysis.

Sections:
  [1] Live multi-source CVE scan for a service/version pair (NVD/CIRCL/GitHub),
      standardized records printed with severity/CVSS provenance/CWE/references
  [2] Standardized-record field integrity checks (no invented values)
  [3] Finding↔CVE correlation demo over scanner-shaped findings + tech tokens
  [4] AI analysis output: executive summary, prioritization, per-finding
      explanation, CVE explainer, report outline, disclaimers/labels
  [5] End-to-end API scan (ports + CVE + AI) against the running backend,
      including persisted ai_analysis/cve blocks in project storage

Network-dependent sections degrade gracefully and say so.
"""

import asyncio
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "tests"))

API = "http://127.0.0.1:8000"


def banner(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)


async def main():
    from scanner.cve_scanner import CVEScanner
    from scanner.cve_intel import standardize_cve_results, correlate_findings
    from scanner.ai_analysis import AiAnalysisEngine

    # ── [1] Live CVE scan ───────────────────────────────────────────────────
    banner("[1] LIVE CVE SCAN — service 'uvicorn' version '0.31' (public advisory APIs)")
    scanner = CVEScanner(open_ports=[{"port": 8000, "service": "uvicorn",
                                      "version": "0.31"}])
    try:
        raw = await scanner.run()
    except Exception as exc:
        print(f"  !! CVE scan failed: {exc} — remaining sections use fixtures")
        raw = {"correlations": [], "total_cves": 0}

    intel = standardize_cve_results(raw)
    print(f"  total records={intel['total_cves']} sources={intel['sources_used']} "
          f"searchsploit={intel['searchsploit_available']}")
    print(f"  summary={json.dumps(intel['summary'])}")
    for rec in intel["records"][:5]:
        print(f"  - {rec['cve_id']:<16} sev={rec['severity']:<8} "
              f"cvss={rec['cvss']['score']} ({rec['cvss']['source']}) "
              f"cwe={rec['cwe_id'] or '-'}")
        print(f"      affected: {rec['affected']['basis']}")
        print(f"      refs: {', '.join(rec['references'][:2])}")
        print(f"      evidence: {rec['evidence'][:110]}")

    # ── [2] Record integrity ────────────────────────────────────────────────
    banner("[2] RECORD INTEGRITY CHECKS")
    problems = []
    for rec in intel["records"]:
        if not rec["cve_id"]:
            problems.append("record without id")
        if rec["cvss"]["score"] is None and rec["cvss"]["source"] != "none":
            problems.append(f"{rec['cve_id']}: score/source mismatch")
        if rec["cvss"]["score"] is not None and rec["cvss"]["source"] == "none":
            problems.append(f"{rec['cve_id']}: fabricated-looking cvss")
        if not rec["references"] and rec["cve_id"].upper().startswith("CVE-"):
            problems.append(f"{rec['cve_id']}: CVE without canonical reference")
    print(f"  records checked={len(intel['records'])} problems={problems if problems else 'none'}")

    # ── [3] Correlation demo ────────────────────────────────────────────────
    banner("[3] FINDING <-> CVE CORRELATION (token-overlap, verification required)")
    findings = [{
        "finding_id": "WEB-DEMO-1", "name": "Missing Security Header",
        "severity": "Low", "status": "confirmed",
        "endpoint": "http://127.0.0.1:8000/", "parameter": "",
        "evidence": "uvicorn server header protections absent",
        "cve_ids": [], "cvss": {"score": None, "source": "none"},
        "remediation": ["add headers"], "confidence": {"score": 94},
    }]
    tech = {"technologies": [{"name": "Python / Uvicorn (ASGI)"}]}
    linkage = correlate_findings(findings, intel or {"records": []}, tech_result=tech)
    print(f"  linked_findings={linkage['linked_findings']} links={linkage['links']} "
          f"tokens={linkage['tokens']}")
    f0 = findings[0]
    print(f"  finding cve_ids={f0['cve_ids']}")
    print(f"  finding cvss={f0['cvss']}")
    for l in f0.get("cve_linkage", []):
        print(f"      link {l['cve_id']}: {l['reason'][:100]}")

    # ── [4] AI analysis ─────────────────────────────────────────────────────
    banner("[4] AI-ASSISTED ANALYSIS (rule-based engine, disclaimed)")
    meta = {"target": "127.0.0.1:8000 (AI-VAPT PRO backend lab)",
            "scan_type": "active",
            "technologies": [t["name"] for t in tech["technologies"]]}
    ai = AiAnalysisEngine().generate(findings, intel or {"records": []}, meta)
    print(f"  generated_by   : {ai['generated_by']}")
    print(f"  model_claim    : {ai['model_claim']}")
    print(f"  disclaimer     : {ai['disclaimer'][:120]}…")
    print(f"  remote         : {json.dumps(ai['remote'])}")
    print("\n  --- executive summary ---")
    for line in ai["executive_summary"].splitlines():
        print(f"  {line}")
    print("\n  --- prioritized findings ---")
    for e in ai["prioritized_findings"]:
        print(f"  #{e['rank']} {e['name']} sev={e['severity']} status={e['status']} "
              f"priority={e['priority_score']}")
        print(f"     {e['explanation'][:180]}")
        print(f"     remediation: {e['remediation_summary'][:150]}")
    print("\n  --- CVE explainer (first record) ---")
    if ai["cve_explanations"]:
        print(f"  {ai['cve_explanations'][0]['explanation'][:600]}")
    else:
        print("  (no CVE records available this run — explainer lists stay empty)")
    print("\n  --- report outline sections ---")
    for section, lines in ai["report_outline"].items():
        print(f"  [{section}]")
        for line in lines[:4]:
            print(f"     {line[:120]}")

    # ── [5] End-to-end API ──────────────────────────────────────────────────
    banner("[5] END-TO-END API SCAN — ports + CVE + AI analysis")
    import requests
    try:
        requests.get(f"{API}/api/health", timeout=4)
    except Exception as exc:
        print(f"  backend unreachable ({exc}) — API section skipped")
        banner("PHASE 6 EVIDENCE COMPLETE")
        return

    body = {
        "target": "127.0.0.1", "ports": True, "cve": True,
        "recon": False, "web": False, "web_vulnerability_scan": False,
        "scan_classification": "active", "port_range": "top-100",
        "version_detect": True,
        "project_name": "Phase 6 Evidence — CVE + AI lab",
    }
    v = requests.post(f"{API}/api/scan/validate", json=body, timeout=10)
    print(f"  validate -> {v.status_code}: {json.dumps(v.json())[:200]}")
    s = requests.post(f"{API}/api/scan", json=body, timeout=10)
    print(f"  start    -> {s.status_code}: {s.json()}")
    scan_id = s.json().get("scan_id")

    status = {}
    for _ in range(150):
        await asyncio.sleep(1)
        status = requests.get(f"{API}/api/scan/{scan_id}/status", timeout=5).json()
        print(f"  status   -> {status.get('status'):8} events={status.get('events_count')}")
        if status.get("status") in ("done", "error", "stopped"):
            break

    stream = requests.get(f"{API}/api/scan/{scan_id}/stream", stream=True, timeout=90)
    events = []
    try:
        for line in stream.iter_lines(decode_unicode=True):
            if line and line.startswith("data: "):
                events.append(json.loads(line[6:]))
    except Exception:
        pass
    kinds = {}
    for e in events:
        kinds[e.get("event")] = kinds.get(e.get("event"), 0) + 1
    print(f"  SSE kinds: {kinds}")
    for e in events:
        if e.get("event") == "ai_analysis":
            data = e.get("data") or {}
            print(f"  ai_analysis event: generated_by={data.get('generated_by')} "
                  f"prioritized={len(data.get('prioritized_findings', []))} "
                  f"cve_explained={len(data.get('cve_explanations', []))}")

    projects = requests.get(f"{API}/api/projects", timeout=5).json()
    match = [p for p in projects if p.get("target") == "127.0.0.1"]
    if not match:
        print("  !! no persisted project for target")
    else:
        p0 = sorted(match, key=lambda p: p.get("updated_at", ""))[-1]
        print(f"  persisted project id={p0['id'][:8]}… scans={p0['scan_count']} "
              f"summary={json.dumps(p0.get('summary', {}))[:260]}")
        detail = requests.get(f"{API}/api/projects/{p0['id']}", timeout=5).json()
        res = detail.get("results", {})
        cve_block = res.get("cve", {})
        ai_block = res.get("ai_analysis", {})
        print(f"  stored cve: total={cve_block.get('total_cves')} "
              f"records={len(cve_block.get('records', []))} "
              f"linkage={json.dumps(cve_block.get('finding_linkage', {'linked_findings': 0}))[:120]}")
        if cve_block.get("records"):
            r0 = cve_block["records"][0]
            print(f"      sample {r0['cve_id']} sev={r0['severity']} "
                  f"cvss={r0['cvss']} cwe={r0['cwe_id'] or '-'}")
        print(f"  stored ai: generated_by={ai_block.get('generated_by')} "
              f"model_claim={str(ai_block.get('model_claim'))[:80]}")
        if ai_block:
            print("\n  stored executive summary (first 500 chars):")
            print("  " + ai_block.get("executive_summary", "")[:500])

    banner("PHASE 6 EVIDENCE COMPLETE")


if __name__ == "__main__":
    asyncio.run(main())
