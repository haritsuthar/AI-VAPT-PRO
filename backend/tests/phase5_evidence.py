"""
Phase 5 live execution evidence — web vulnerability scanning.

All probing targets an authorized in-process vulnerable lab bound to
127.0.0.1 (tests/web_lab.py). Sections:
  [1] Authorization verdicts for URL-form targets (local allow, public deny)
  [2] Simple web engine scan of the lab, standardized findings table
  [3] XXE tester results against the lab's XML endpoint
  [4] Orchestrator multi-phase scan of the lab (injection/XSS/misconfig/XXE)
  [5] End-to-end API scan against the running backend (when reachable)

Run with the backend running on :8000:
    venv\\Scripts\\python.exe tests\\phase5_evidence.py
"""

import asyncio
import json
import sys
import threading
from pathlib import Path

BACKEND = Path(__file__).parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "tests"))

API = "http://127.0.0.1:8000"


def banner(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)


def row(f):
    return (f"  {f['severity']:<8} {f['status']:<9} {f['name']:<34} "
            f"{f['cwe_id']:<9} conf={f['confidence']['score']} "
            f"cvss={f['cvss']['score']} ({f['cvss']['source']})\n"
            f"      endpoint={f['endpoint'][:70]} param={f['parameter'][:20]}\n"
            f"      evidence: {f['evidence'][:96]}")


async def main():
    from tests.web_lab import VulnLab
    from scanner.authorization import authorize_target
    from scanner.web_scanner import WebScanner
    from scanner.web.xxe_tester import XXETester
    from scanner.web.web_scanner_orchestrator import WebVulnerabilityScanner, WebScanConfiguration
    from scanner.web.finding_normalizer import standardize_web_results

    lab = await VulnLab().start()
    try:
        # ── [1] Authorization ────────────────────────────────────────────────
        banner("[1] AUTHORIZATION — URL-form targets")
        for target, scope in [(lab.url + "/search?q=x", None),
                               ("http://localhost:5173/", None),
                               ("https://public-target.example.com/app", None),
                               ("https://app.mycorp.example.com/x", ["mycorp.example.com"])]:
            ok, reason = authorize_target(target, scope)
            print(f"  {'ALLOW' if ok else 'DENY ':5} {target[:52]:<52} {reason[:70]}")

        # ── [2] Simple engine ──────────────────────────────────────────────
        banner(f"[2] SIMPLE WEB ENGINE — {lab.url}")
        scanner = WebScanner(lab.url, timeout=5, depth=3)
        raw = await scanner.run()
        simple = standardize_web_results(raw, engine="simple")
        print(f"  target={simple['target']}  findings={simple['total_findings']}  "
              f"summary={json.dumps(simple['summary']['by_severity'])} "
              f"status={json.dumps(simple['summary']['by_status'])}")
        for f in simple["findings"]:
            print(row(f))

        # ── [3] XXE tester ──────────────────────────────────────────────────
        banner("[3] XXE TESTER — lab /xml endpoint")
        tester = XXETester(timeout=5)
        xxe_findings = await asyncio.to_thread(tester.test_target, lab.url, 3)
        xxe_payload = standardize_web_results(
            {"metadata": {"target_url": lab.url}, "findings": xxe_findings},
            engine="orchestrator")
        print(f"  findings={xxe_payload['total_findings']}")
        for f in xxe_payload["findings"]:
            print(row(f))

        # ── [4] Orchestrator ────────────────────────────────────────────────
        banner(f"[4] ORCHESTRATOR MULTI-PHASE SCAN — {lab.url}")
        cfg = WebScanConfiguration(
            target_url=lab.url,
            scope=[lab.netloc],
            scope_strict=True,
            override_robots_txt=True,
            verify_ssl=True,
            request_timeout=5.0,
            depth=3,
            test_injection=True,
            test_xss=True,
            test_auth=False,
            test_idor=False,
            test_csrf_ssrf=False,
            test_file_upload=False,
            test_misconfiguration=True,
            test_sensitive_data=False,
            test_business_logic=False,
            test_rate_limiting=False,
            test_xxe=True,
            max_pages_to_crawl=5,
            max_payloads_per_param=15,
            rate_limit_delay=0.05,
        )
        orch = WebVulnerabilityScanner(cfg)
        holder = {}

        def run_orch():
            try:
                holder["res"] = orch.run_scan()
            except Exception as exc:  # surface real failures, never swallow
                holder["err"] = repr(exc)

        worker = threading.Thread(target=run_orch, daemon=True)
        worker.start()
        worker.join(timeout=300)
        if worker.is_alive():
            print("  !! orchestrator exceeded 300s — evidence continues without it")
        elif "err" in holder:
            print(f"  !! orchestrator error: {holder['err']}")
        else:
            orch_payload = standardize_web_results(holder.get("res") or {}, engine="orchestrator")
            print(f"  findings={orch_payload['total_findings']}  "
                  f"high={orch_payload['high_severity_count']}  "
                  f"status={json.dumps(orch_payload['summary']['by_status'])}")
            print(f"  by_type={json.dumps(orch_payload['summary']['by_type'])}")
            print(f"  by_owasp={json.dumps(orch_payload['summary']['by_owasp'])}")
            for f in orch_payload["findings"]:
                print(row(f))
            fabricated = [f for f in orch_payload["findings"]
                          if f["cvss"]["score"] is not None and f["cvss"]["source"] == "none"]
            print(f"  fabricated-CVSS check: {len(fabricated)} finding(s) (must be 0)")

        # ── [5] API end-to-end ─────────────────────────────────────────────
        banner("[5] END-TO-END API SCAN — backend on :8000")
        import requests
        try:
            requests.get(f"{API}/api/health", timeout=4)
        except Exception as exc:
            print(f"  backend unreachable ({exc}) — API section skipped")
            banner("PHASE 5 EVIDENCE COMPLETE")
            return

        body = {
            "target": lab.url,
            "scope": [lab.netloc],
            "recon": False, "ports": False, "cve": False,
            "web": False,
            "web_vulnerability_scan": True,
            "web_depth": 3,
            "scan_classification": "active",
            "web_test_injection": True,
            "web_test_xss": True,
            "web_test_auth": False,
            "web_test_idor": False,
            "web_test_csrf_ssrf": False,
            "web_test_file_upload": False,
            "web_test_misconfiguration": True,
            "web_test_sensitive_data": False,
            "web_test_business_logic": False,
            "web_test_rate_limiting": False,
            "web_test_xxe": True,
            "project_name": "Phase 5 Evidence — web lab",
        }
        v = requests.post(f"{API}/api/scan/validate", json=body, timeout=10)
        print(f"  validate -> {v.status_code}: {json.dumps(v.json())[:240]}")
        s = requests.post(f"{API}/api/scan", json=body, timeout=10)
        print(f"  start    -> {s.status_code}: {s.json()}")
        scan_id = s.json().get("scan_id")

        status = {}
        for _ in range(120):
            await asyncio.sleep(1)
            status = requests.get(f"{API}/api/scan/{scan_id}/status", timeout=5).json()
            print(f"  status   -> {status.get('status'):8} events={status.get('events_count')}")
            if status.get("status") in ("done", "error", "stopped"):
                break

        stream = requests.get(f"{API}/api/scan/{scan_id}/stream", stream=True, timeout=60)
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
        print(f"  SSE events: {len(events)} kinds={kinds}")

        projects = requests.get(f"{API}/api/projects", timeout=5).json()
        match = [p for p in projects if p.get("target") == lab.url]
        if not match:
            print("  !! no persisted project for the lab target")
        else:
            p0 = match[0]
            print(f"  persisted project id={p0['id'][:8]}… scans={p0['scan_count']} "
                  f"summary={json.dumps(p0.get('summary', {}))[:220]}")
            detail = requests.get(f"{API}/api/projects/{p0['id']}", timeout=5).json()
            wv = detail.get("results", {}).get("web_vulnerabilities", {})
            print(f"  stored web findings={wv.get('total_findings')} "
                  f"confirmed={wv.get('summary', {}).get('by_status', {}).get('confirmed')} "
                  f"suspected={wv.get('summary', {}).get('by_status', {}).get('suspected')}")
            for f in (wv.get("findings") or [])[:8]:
                print(row(f))
            bad_cvss = [f for f in (wv.get("findings") or [])
                        if f["cvss"]["score"] is not None and f["cvss"]["source"] == "none"]
            print(f"  fabricated-CVSS check (stored): {len(bad_cvss)} (must be 0)")

        banner("PHASE 5 EVIDENCE COMPLETE")
    finally:
        await lab.stop()


if __name__ == "__main__":
    asyncio.run(main())
