"""
Live end-to-end scan: starts an in-process vulnerable HTTP server,
runs a full web vulnerability + port scan against it via the running
AI-VAPT PRO backend, and prints every result.
"""
import asyncio
import json
import sys
import requests

sys.path.insert(0, ".")
sys.path.insert(0, "tests")

from tests.web_lab import VulnLab   # authorized in-process vulnerable lab

API = "http://localhost:8000"


def banner(t):
    print("\n" + "=" * 60)
    print(t)
    print("=" * 60)


async def main():
    lab = await VulnLab().start()

    try:
        banner("STEP 1 — Pre-flight validation")
        body = {
            "target": lab.url,
            "scope": [lab.netloc],
            "scan_classification": "active",
            "recon": False,
            "ports": True,
            "cve": False,
            "web": False,
            "web_vulnerability_scan": True,
            "web_depth": 3,
            "web_test_injection": True,
            "web_test_xss": True,
            "web_test_auth": False,
            "web_test_idor": False,
            "web_test_csrf_ssrf": False,
            "web_test_file_upload": True,
            "web_test_misconfiguration": True,
            "web_test_sensitive_data": False,
            "web_test_business_logic": False,
            "web_test_rate_limiting": False,
            "web_test_xxe": True,
            "project_name": "Live Run — AI-VAPT PRO",
        }
        v = requests.post(API + "/api/scan/validate", json=body, timeout=10).json()
        print("valid        :", v.get("valid"))
        print("authorized   :", v.get("authorization", {}).get("authorized"))
        print("reason       :", v.get("authorization", {}).get("reason", "")[:80])
        for w in v.get("warnings", []):
            print("  WARNING:", w.get("message", "")[:100])

        banner("STEP 2 — Start scan")
        s = requests.post(API + "/api/scan", json=body, timeout=10).json()
        scan_id = s["scan_id"]
        print("scan_id      :", scan_id)

        banner("STEP 3 — Stream events (polling status)")
        for i in range(300):
            await asyncio.sleep(1)
            st = requests.get(API + "/api/scan/" + scan_id + "/status", timeout=5).json()
            print("  [{:>3}s] status={} events={}".format(i + 1, st["status"], st["events_count"]))
            if st["status"] in ("done", "error", "stopped"):
                break
        print("Final status :", st["status"])

        banner("STEP 4 — Collect SSE events")
        events = []
        try:
            stream = requests.get(
                API + "/api/scan/" + scan_id + "/stream",
                stream=True, timeout=120
            )
            for line in stream.iter_lines(decode_unicode=True):
                if line and line.startswith("data: "):
                    events.append(json.loads(line[6:]))
        except Exception as exc:
            print("Stream read error:", exc)

        kinds = {}
        for e in events:
            kinds[e.get("event")] = kinds.get(e.get("event"), 0) + 1
        print("Total events :", len(events))
        print("Event kinds  :", kinds)

        banner("STEP 5 — Scan results")

        # Ports
        ports_data = next((e["data"] for e in events if e.get("event") == "ports"), {}) or {}
        print("Engine       :", ports_data.get("engine", "unknown"))
        open_ports = ports_data.get("open_ports", [])
        print("Open ports   :", len(open_ports))
        for p in open_ports:
            print("  {}/{} {} product={}".format(
                p["port"], p["proto"], p["service"], p.get("product") or "-"))

        # Web vulnerabilities
        wv = next((e["data"] for e in events if e.get("event") == "web_vulnerabilities"), {}) or {}
        total = wv.get("total_findings", 0)
        summary = wv.get("summary", {}).get("by_status", {})
        print("\nWeb findings :", total)
        print("Confirmed    :", summary.get("confirmed", 0))
        print("Suspected    :", summary.get("suspected", 0))
        for f in wv.get("findings", []):
            print("  [{sev}] [{status}] {name} | CWE={cwe} | CVSS={cvss} ({src})".format(
                sev=f["severity"],
                status=f["status"],
                name=f["name"],
                cwe=f.get("cwe_id", "-"),
                cvss=f.get("cvss", {}).get("score", "-"),
                src=f.get("cvss", {}).get("source", "-"),
            ))
            print("    endpoint : {}".format(f.get("endpoint", "")[:80]))
            print("    evidence : {}".format(f.get("evidence", "")[:100]))

        # AI analysis
        ai = next((e["data"] for e in events if e.get("event") == "ai_analysis"), {}) or {}
        print("\nAI engine    :", ai.get("generated_by", "-"))
        print("AI disclaimer:", ai.get("disclaimer", "")[:80])
        print("Prioritized  :", len(ai.get("prioritized_findings", [])))
        for pf in ai.get("prioritized_findings", [])[:3]:
            print("  #{}  {} ({}) priority={}".format(
                pf["rank"], pf["name"], pf["severity"], pf["priority_score"]))
            print("     {}".format(pf.get("explanation", "")[:120]))

        # Executive summary
        print("\nExecutive summary:")
        for line in ai.get("executive_summary", "").splitlines()[:6]:
            print("  " + line)

        banner("STEP 6 — Export verification")
        done_ev = next((e for e in events if e.get("event") == "done"), {})
        pid = done_ev.get("project_id", "")
        if pid:
            for fmt in ("json", "csv", "html", "xlsx", "sarif"):
                r = requests.get(
                    "{}/api/exports/scan/{}?format={}".format(API, pid, fmt),
                    timeout=30
                )
                ctype = r.headers.get("content-type", "")[:35]
                print("  export {} -> {} {}B ctype={}".format(
                    fmt.ljust(8), r.status_code, len(r.content), ctype))
            # Executive PDF
            pr = requests.get(
                "{}/api/reports/executive/{}/pdf".format(API, pid), timeout=30
            )
            print("  exec PDF  -> {} {}B".format(pr.status_code, len(pr.content)))
            print("\nProject ID   :", pid)
        else:
            print("No project_id in done event.")

        banner("SCAN COMPLETE")
        print("UI:    http://localhost:8000")
        print("Docs:  http://localhost:8000/docs")
        if pid:
            print("View:  http://localhost:8000  -> Projects -> Live Run - AI-VAPT PRO")

    finally:
        await lab.stop()


asyncio.run(main())
