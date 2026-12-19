"""
Phase 7 evidence — frontend/backend integration.

Verifies the wiring the merged frontend depends on:
  [1] FastAPI serves the built frontend (index.html + hashed assets) at :8000
  [2] Dashboard page data call (GET /api/dashboard)
  [3] Projects list/detail calls (GET /api/projects, /api/projects/{id})
  [4] Scan page calls: validate -> start -> SSE stream (module + AI events)
      executed against the authorized in-process vulnerable lab, so the
      findings/CVE/AI payloads match what ResultBlocks/VulnerabilityDashboard
      render
  [5] Export endpoints used by ProjectDetailPage (json/pdf/excel/sarif)
  [6] Field-shape assertions for every renderer input
"""

import asyncio
import json
import re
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
    import requests
    from tests.web_lab import VulnLab

    # [1] Served frontend
    banner("[1] SERVED FRONTEND")
    try:
        home = requests.get(f"{API}/", timeout=5)
    except Exception as exc:
        print(f"  !! backend unreachable ({exc}) — run backend first")
        return
    print(f"  GET / -> {home.status_code} bytes={len(home.content)}")
    html = home.text
    print(f"  root div present: {'id=\"root\"' in html}")
    asset = re.search(r'src="(/assets/index-[^"]+\.js)"', html)
    css = re.search(r'href="(/assets/index-[^"]+\.css)"', html)
    print(f"  asset refs: js={bool(asset)} css={bool(css)}")
    js_status = requests.get(f"{API}{asset.group(1)}", timeout=10).status_code if asset else 0
    css_status = requests.get(f"{API}{css.group(1)}", timeout=10).status_code if css else 0
    print(f"  GET js asset -> {js_status}; GET css asset -> {css_status}")
    print(f"  title tag: {re.search(r'<title>(.*?)</title>', html).group(1)}")

    # [2] Dashboard call
    banner("[2] DASHBOARD PAGE DATA CALL")
    stats = requests.get(f"{API}/api/dashboard", timeout=5).json()
    print(f"  totals={json.dumps(stats.get('totals'))}")
    print(f"  severity={json.dumps(stats.get('severity'))}")
    print(f"  module_usage={json.dumps(stats.get('module_usage'))}")

    # [3] Projects calls
    banner("[3] PROJECTS PAGE CALLS")
    projects = requests.get(f"{API}/api/projects", timeout=5).json()
    print(f"  list -> {len(projects)} project(s)")
    sample = next((p for p in projects if p.get("scan_count", 0) > 0), projects[0] if projects else None)
    detail = None
    if sample:
        detail = requests.get(f"{API}/api/projects/{sample['id']}", timeout=5).json()
        print(f"  detail id={sample['id'][:8]}… target={sample['target']} scans={detail['scan_count']}")
        print(f"  detail keys: {sorted(k for k in detail.keys())}")
    else:
        print("  (no projects persisted yet — detail call exercised after the scan below)")

    # [4] Scan lifecycle against the vulnerable lab (UI payload shapes)
    banner("[4] SCAN PAGE LIFECYCLE — authorized vulnerable lab")
    lab = await VulnLab().start()
    scan_id = None
    try:
        body = {
            "target": lab.url,
            "scope": [lab.netloc],
            "scan_classification": "active",
            "recon": False, "ports": False, "cve": False,
            "web": False,
            "web_vulnerability_scan": True,
            "web_depth": 3,
            "web_test_injection": True, "web_test_xss": True,
            "web_test_auth": False, "web_test_idor": False,
            "web_test_csrf_ssrf": False, "web_test_file_upload": True,
            "web_test_misconfiguration": True, "web_test_sensitive_data": False,
            "web_test_business_logic": False, "web_test_rate_limiting": False,
            "web_test_xxe": True,
            "project_name": "Phase 7 Evidence — UI integration lab",
        }
        v = requests.post(f"{API}/api/scan/validate", json=body, timeout=10)
        print(f"  validate -> {v.status_code} valid={v.json().get('valid')}")
        s = requests.post(f"{API}/api/scan", json=body, timeout=10)
        scan_id = s.json().get("scan_id")
        print(f"  start -> {s.status_code} scan_id={scan_id[:8]}…")

        events = []
        for _ in range(180):
            await asyncio.sleep(1)
            st = requests.get(f"{API}/api/scan/{scan_id}/status", timeout=5).json()
            if st["status"] in ("done", "error", "stopped"):
                print(f"  final status -> {st['status']} events={st['events_count']}")
                break
        stream = requests.get(f"{API}/api/scan/{scan_id}/stream", stream=True, timeout=90)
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

        wv = next((e["data"] for e in events if e.get("event") == "web_vulnerabilities"), None)
        ai = next((e["data"] for e in events if e.get("event") == "ai_analysis"), None)
        done = next((e for e in events if e.get("event") == "done"), None)
        pid = (done or {}).get("project_id")

        # Renderer-shape assertions (ResultBlocks / VulnerabilityDashboard inputs)
        problems = []
        if wv:
            for f in wv.get("findings", []):
                for key in ("finding_id", "name", "severity", "status", "endpoint",
                            "parameter", "evidence", "cwe_id", "cve_ids", "cvss",
                            "owasp_category", "remediation", "confidence"):
                    if key not in f:
                        problems.append(f"finding missing {key}")
                if f["cvss"].get("score") is not None and f["cvss"].get("source") == "none":
                    problems.append("finding cvss provenance missing")
            print(f"  web payload: findings={wv.get('total_findings')} "
                  f"status={json.dumps(wv.get('summary', {}).get('by_status'))}")
        else:
            problems.append("no web_vulnerabilities event")
        if ai:
            print(f"  ai payload: engine={ai.get('generated_by')} "
                  f"prioritized={len(ai.get('prioritized_findings', []))} "
                  f"cve_explainers={len(ai.get('cve_explanations', []))}")
            for key in ("executive_summary", "prioritized_findings", "cve_explanations",
                        "report_outline", "disclaimer", "model_claim"):
                if key not in ai:
                    problems.append(f"ai missing {key}")
        else:
            problems.append("no ai_analysis event")
        print(f"  renderer-shape problems: {problems if problems else 'none'}")

        detail = requests.get(f"{API}/api/projects/{pid}", timeout=5).json() if pid else detail
        if detail:
            res = detail.get("results", {})
            print(f"  stored detail: scans={detail['scan_count']} "
                  f"web_findings={res.get('web_vulnerabilities', {}).get('total_findings')} "
                  f"ai={bool(res.get('ai_analysis'))}")
            hist = detail.get("scans", [])
            print(f"  history selectable entries: {len(hist)}")

        # [5] Export endpoints used by ProjectDetailPage
        banner("[5] PROJECT DETAIL EXPORT CALLS")
        for fmt in ("json", "csv", "html", "markdown", "xlsx", "sarif"):
            try:
                r = requests.get(f"{API}/api/exports/scan/{pid}?format={fmt}", timeout=30)
                ctype = r.headers.get("content-type", "")
                print(f"  export {fmt:<9} -> {r.status_code} ctype={ctype[:40]} bytes={len(r.content)}")
            except Exception as exc:
                print(f"  export {fmt:<9} -> ERROR {exc}")
        for label, path in (
            ("exec pdf", f"/api/reports/executive/{pid}/pdf"),
            ("exec html", f"/api/reports/executive/{pid}/html"),
            ("exec data", f"/api/reports/executive/{pid}"),
        ):
            try:
                r = requests.get(f"{API}{path}", timeout=30)
                ctype = r.headers.get("content-type", "")
                print(f"  {label:<10} -> {r.status_code} ctype={ctype[:40]} bytes={len(r.content)}")
            except Exception as exc:
                print(f"  {label:<10} -> ERROR {exc}")
    finally:
        await lab.stop()

    banner("PHASE 7 EVIDENCE COMPLETE")


if __name__ == "__main__":
    asyncio.run(main())
