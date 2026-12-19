"""
Phase 8 evidence — complete testing matrix against authorized labs.

Sections (mapping to the Phase 8 checklist):
  [1]  Backend startup / health
  [2]  Frontend startup (backend serves built bundle)
  [3]  API connectivity (dashboard + projects)
  [4]  Database persistence + scan history (two scans, same target)
  [5]  Reconnaissance (passive-only authorized scan of example.com)
  [6]  Port scanning (127.0.0.1, fallback engine)
  [7]  Web vulnerability assessment (vulnerable lab, full suite)
  [8]  CVE integration (records + provenance stored)
  [9]  AI analysis (stored payload blocks)
  [10] Reporting (all exports + executive artifacts)
  [11] Error handling (invalid target, missing resources, stop semantics)
  [12] Authorization & scope enforcement (deny-by-default, passive bypass note)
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


async def run_scan(requests, body, label, max_wait=300):
    started = requests.post(f"{API}/api/scan", json=body, timeout=10)
    scan_id = started.json().get("scan_id")
    status = {}
    for _ in range(max_wait):
        await asyncio.sleep(1)
        status = requests.get(f"{API}/api/scan/{scan_id}/status", timeout=5).json()
        if status.get("status") in ("done", "error", "stopped"):
            break
    events = []
    stream = requests.get(f"{API}/api/scan/{scan_id}/stream", stream=True, timeout=max_wait + 30)
    try:
        for line in stream.iter_lines(decode_unicode=True):
            if line and line.startswith("data: "):
                events.append(json.loads(line[6:]))
    except Exception:
        pass
    kinds = {}
    for e in events:
        kinds[e.get("event")] = kinds.get(e.get("event"), 0) + 1
    print(f"  [{label}] status={status.get('status')} events={len(events)} kinds={kinds}")
    return {"scan_id": scan_id, "status": status, "events": events, "kinds": kinds}


def event_data(events, kind):
    return next((e.get("data") for e in events if e.get("event") == kind), None)


async def main():
    import requests
    from tests.web_lab import VulnLab

    try:
        health = requests.get(f"{API}/api/health", timeout=5)
    except Exception as exc:
        print(f"backend unreachable: {exc}")
        return

    # [1] Backend startup
    banner("[1] BACKEND STARTUP / HEALTH")
    h = health.json()
    print(f"  /api/health -> {health.status_code} status={h.get('status')} "
          f"db_ok={h.get('database', {}).get('ok')} nmap_available={h.get('tools', {}).get('nmap', {}).get('available')}")

    # [2] Frontend startup
    banner("[2] FRONTEND STARTUP (served by backend)")
    page = requests.get(f"{API}/", timeout=5)
    import re
    js_path = re.search(r'src="(/assets/index-[^"]+\.js)"', page.text).group(1)
    css_path = re.search(r'href="(/assets/index-[^"]+\.css)"', page.text).group(1)
    print(f"  index -> {page.status_code}; js -> {requests.get(API + js_path, timeout=10).status_code}; "
          f"css -> {requests.get(API + css_path, timeout=10).status_code}")

    # [3] API connectivity
    banner("[3] API CONNECTIVITY")
    stats = requests.get(f"{API}/api/dashboard", timeout=5).json()
    projects = requests.get(f"{API}/api/projects", timeout=5).json()
    print(f"  dashboard totals={json.dumps(stats.get('totals'))}")
    print(f"  severity={json.dumps(stats.get('severity'))} module_usage={json.dumps(stats.get('module_usage'))}")
    print(f"  projects listed={len(projects)}")

    lab = await VulnLab().start()
    base_body = {
        "target": lab.url, "scope": [lab.netloc],
        "scan_classification": "active", "recon": False, "ports": False,
        "cve": False, "web": False,
        "web_depth": 3,
        "web_test_auth": False, "web_test_idor": False, "web_test_csrf_ssrf": False,
        "web_test_sensitive_data": False, "web_test_business_logic": False,
        "web_test_rate_limiting": False,
    }

    # [4]+[7] Two web scans on the same lab target (persistence + history, full suite first)
    banner("[4]/[7] WEB VULNERABILITY ASSESSMENT + DB PERSISTENCE/HISTORY")
    full_suite = {**base_body, "web_vulnerability_scan": True,
                  "web_test_injection": True, "web_test_xss": True,
                  "web_test_file_upload": True, "web_test_misconfiguration": True,
                  "web_test_xxe": True,
                  "project_name": "Phase 8 Evidence — web lab (full suite)"}
    run1 = await run_scan(requests, full_suite, "web full suite")
    mini_suite = {**base_body, "web_vulnerability_scan": True,
                  "web_test_injection": False, "web_test_xss": False,
                  "web_test_file_upload": False, "web_test_misconfiguration": True,
                  "web_test_xxe": True,
                  "project_name": "Phase 8 Evidence — web lab (mini rescan)"}
    run2 = await run_scan(requests, mini_suite, "web mini rescan")

    web1 = event_data(run1["events"], "web_vulnerabilities") or {}
    names1 = sorted({f["name"] for f in web1.get("findings", [])})
    print(f"  full-suite findings={web1.get('total_findings')} status={json.dumps(web1.get('summary', {}).get('by_status'))}")
    print(f"  full-suite finding names: {names1}")
    scope_fix_ok = ("SQL Injection" in names1 and "Cross-Site Scripting" in names1)
    print(f"  orchestrator SQLi/XSS phases executed (scope fix verified): {scope_fix_ok}")

    done1 = next((e for e in run1["events"] if e.get("event") == "done"), {})
    done2 = next((e for e in run2["events"] if e.get("event") == "done"), {})
    pid = done1.get("project_id") or done2.get("project_id")
    detail = requests.get(f"{API}/api/projects/{pid}", timeout=5).json()
    print(f"  persisted project scans={detail['scan_count']} (history entries={len(detail['scans'])})")
    first_results = (detail["scans"][0].get("results") or {})
    print(f"  history[0] web findings preserved: "
          f"{first_results.get('web_vulnerabilities', {}).get('total_findings')}")

    # [5] Recon (passive-only authorized OSINT domain)
    banner("[5] RECONNAISSANCE — passive example.com")
    passive_body = {
        "target": "example.com", "scan_classification": "passive",
        "recon": True, "ports": False, "cve": False, "web": False,
        "web_vulnerability_scan": False,
        "project_name": "Phase 8 Evidence — passive recon",
    }
    run_recon = await run_scan(requests, passive_body, "passive recon", max_wait=360)
    recon = event_data(run_recon["events"], "recon") or {}
    whois = recon.get("whois") or {}
    print(f"  subdomains={recon.get('total')} passive_candidates={recon.get('passive_found')}")
    print(f"  root NS={recon.get('root', {}).get('ns')}")
    print(f"  WHOIS registrar={whois.get('registrar')} registered={whois.get('events', {}).get('registration')}")
    intrusive_kinds = [k for k in ("ports", "web", "web_vulnerabilities") if run_recon["kinds"].get(k)]
    print(f"  passive scan emitted intrusive module events: {intrusive_kinds or 'none (correct)'}")

    # [6] Port scan (localhost lab host)
    banner("[6] PORT SCANNING — 127.0.0.1")
    ports_body = {
        "target": "127.0.0.1", "scan_classification": "active",
        "ports": True, "cve": True, "recon": False, "web": False,
        "web_vulnerability_scan": False, "port_range": "top-100",
        "version_detect": True,
        "project_name": "Phase 8 Evidence — localhost ports + CVE",
    }
    run_ports = await run_scan(requests, ports_body, "ports + cve", max_wait=360)
    ports = event_data(run_ports["events"], "ports") or {}
    print(f"  engine={ports.get('engine')} open_ports={len(ports.get('open_ports', []))}")
    for p in ports.get("open_ports", []):
        print(f"    {p.get('port')}/{p.get('proto')} {p.get('service')} product={p.get('product') or '-'}")

    # [8] CVE records from the ports scan project
    banner("[8] CVE INTEGRATION — stored records")
    pid_ports = next((e for e in run_ports["events"] if e.get("event") == "done"), {}).get("project_id")
    det_ports = requests.get(f"{API}/api/projects/{pid_ports}", timeout=5).json()
    cve = det_ports["results"].get("cve", {})
    print(f"  total_records={cve.get('total_cves')} sources={cve.get('sources_used')}")
    for rec in cve.get("records", [])[:4]:
        print(f"    {rec['cve_id']} sev={rec['severity']} cvss={rec['cvss']} cwe={rec['cwe_id'] or '-'}")
    linkage = cve.get("finding_linkage", {})
    print(f"  finding linkage: {json.dumps({k: linkage.get(k) for k in ('linked_findings', 'links')})}")

    # [9] AI analysis payloads
    banner("[9] AI ANALYSIS — stored payloads")
    ai_lab = detail["results"].get("ai_analysis", {})
    ai_ports = det_ports["results"].get("ai_analysis", {})
    print(f"  lab project: engine={ai_lab.get('generated_by')} prioritized={len(ai_lab.get('prioritized_findings', []))} "
          f"cve_explainers={len(ai_lab.get('cve_explanations', []))}")
    print(f"  ports project: engine={ai_ports.get('generated_by')} "
          f"cve_explainers={len(ai_ports.get('cve_explanations', []))} "
          f"remote={json.dumps(ai_ports.get('remote'))}")
    print("  lab executive summary (first lines):")
    for line in (ai_lab.get("executive_summary") or "").splitlines()[:4]:
        print(f"    {line}")

    # [10] Reporting artifacts
    banner("[10] REPORTING — exports + executive")
    for fmt in ("json", "csv", "html", "markdown", "xlsx", "sarif"):
        r = requests.get(f"{API}/api/exports/scan/{pid}?format={fmt}", timeout=40)
        print(f"  export {fmt:<9} -> {r.status_code} ctype={r.headers.get('content-type', '')[:36]} bytes={len(r.content)}")
    for label, path in (("exec data", f"/api/reports/executive/{pid}"),
                        ("exec html", f"/api/reports/executive/{pid}/html"),
                        ("exec pdf", f"/api/reports/executive/{pid}/pdf")):
        r = requests.get(f"{API}{path}", timeout=40)
        print(f"  {label:<10} -> {r.status_code} ctype={r.headers.get('content-type', '')[:30]} bytes={len(r.content)}")
    exec_data = requests.get(f"{API}/api/reports/executive/{pid}", timeout=20).json()
    metrics = exec_data.get("metrics", {})
    print(f"  exec metrics: total={metrics.get('total_findings')} confirmed={metrics.get('confirmed_findings')} "
          f"suspected={metrics.get('suspected_findings')} cves={metrics.get('total_cves')} "
          f"ai_engine={metrics.get('ai_analysis_engine')}")
    print(f"  exec risk: score={exec_data.get('risk_score')} level={exec_data.get('risk_level')}")

    # [11] Error handling
    banner("[11] ERROR HANDLING")
    bad = await run_scan(requests, {
        "target": "not a target!!!", "scan_classification": "active",
        "ports": True, "recon": False, "cve": False, "web": False,
        "web_vulnerability_scan": False,
    }, "invalid target")
    auth_err = next((e for e in bad["events"] if e.get("event") == "module_error"
                    and e.get("module") == "authorization"), None)
    print(f"  invalid target -> final={bad['status'].get('status')} auth_module_error={bool(auth_err)}")
    stop_resp = requests.delete(f"{API}/api/scan/{run_ports['scan_id']}", timeout=5)
    print(f"  stop finished scan -> {stop_resp.status_code} body={stop_resp.json()}")
    missing_scan = requests.get(f"{API}/api/scan/00000000-0000-0000-0000-000000000000/status", timeout=5)
    missing_export = requests.get(f"{API}/api/exports/scan/00000000-0000-0000-0000-000000000000?format=json", timeout=5)
    missing_project = requests.get(f"{API}/api/projects/00000000-0000-0000-0000-000000000000", timeout=5)
    print(f"  missing resources -> scan={missing_scan.status_code} export={missing_export.status_code} project={missing_project.status_code}")

    # [12] Authorization & scope enforcement
    banner("[12] AUTHORIZATION & SCOPE ENFORCEMENT")
    pub_body = {"target": "203.0.113.10", "scan_classification": "active",
                "ports": True, "recon": False, "cve": False, "web": False,
                "web_vulnerability_scan": False}
    v_denied = requests.post(f"{API}/api/scan/validate", json=pub_body, timeout=10).json()
    print(f"  validate public active -> valid={v_denied.get('valid')} "
          f"authorized={v_denied.get('authorization', {}).get('authorized')}")
    denied_run = await run_scan(requests, pub_body, "unauthorized public active")
    denied_auth_err = next((e for e in denied_run["events"] if e.get("event") == "module_error"
                            and e.get("module") == "authorization"), None)
    print(f"  unauthorized scan final={denied_run['status'].get('status')} auth_denied_event={bool(denied_auth_err)}")
    passive_public = {**pub_body, "target": "example.com", "scan_classification": "passive",
                      "ports": False, "recon": True}
    v_passive = requests.post(f"{API}/api/scan/validate", json=passive_public, timeout=10).json()
    print(f"  validate passive public -> valid={v_passive.get('valid')} "
          f"note={v_passive.get('authorization', {}).get('note', '')[:80]}")
    scoped = {**pub_body, "target": "sub.mycorp.example.com", "scope": ["mycorp.example.com"]}
    v_scoped = requests.post(f"{API}/api/scan/validate", json=scoped, timeout=10).json()
    print(f"  validate scoped domain -> valid={v_scoped.get('valid')} "
          f"authorized={v_scoped.get('authorization', {}).get('authorized')}")

    await lab.stop()
    banner("PHASE 8 EVIDENCE COMPLETE")


if __name__ == "__main__":
    asyncio.run(main())
