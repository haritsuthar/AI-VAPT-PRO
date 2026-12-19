import asyncio
import json
import sys
import requests

sys.path.insert(0, ".")
sys.path.insert(0, "tests")
from tests.web_lab import VulnLab


async def main():
    lab = await VulnLab().start()
    try:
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
            "project_name": "Live Run Verification",
        }

        # Pre-flight validate
        v = requests.post("http://localhost:8000/api/scan/validate", json=body, timeout=10).json()
        valid = v.get("valid")
        authorized = v.get("authorization", {}).get("authorized")
        warnings = [w.get("message") for w in v.get("warnings", [])]
        print("VALIDATE -> valid={} authorized={}".format(valid, authorized))
        if warnings:
            for w in warnings:
                print("  WARN: {}".format(w))

        # Start scan
        s = requests.post("http://localhost:8000/api/scan", json=body, timeout=10).json()
        scan_id = s["scan_id"]
        print("STARTED  -> scan_id={}...".format(scan_id[:12]))

        # Poll until done
        for _ in range(300):
            await asyncio.sleep(1)
            st = requests.get(
                "http://localhost:8000/api/scan/{}/status".format(scan_id), timeout=5
            ).json()
            if st["status"] in ("done", "error", "stopped"):
                print("FINISHED -> status={} events={}".format(st["status"], st["events_count"]))
                break

        # Collect SSE events
        events = []
        try:
            stream = requests.get(
                "http://localhost:8000/api/scan/{}/stream".format(scan_id),
                stream=True, timeout=120
            )
            for line in stream.iter_lines(decode_unicode=True):
                if line and line.startswith("data: "):
                    events.append(json.loads(line[6:]))
        except Exception:
            pass

        kinds = {}
        for e in events:
            kinds[e.get("event")] = kinds.get(e.get("event"), 0) + 1
        print("SSE      -> {} events: {}".format(len(events), kinds))

        wv = next((e["data"] for e in events if e.get("event") == "web_vulnerabilities"), {}) or {}
        ai = next((e["data"] for e in events if e.get("event") == "ai_analysis"), {}) or {}
        done_ev = next((e for e in events if e.get("event") == "done"), {})
        pid = done_ev.get("project_id", "")

        total = wv.get("total_findings", 0)
        confirmed = wv.get("summary", {}).get("by_status", {}).get("confirmed", 0)
        print("WEB      -> findings={} confirmed={}".format(total, confirmed))

        names = sorted({f["name"] for f in wv.get("findings", [])})
        print("VULNS    -> {}".format(names))

        ai_engine = ai.get("generated_by", "")
        ai_prio = len(ai.get("prioritized_findings", []))
        print("AI       -> engine={} prioritized={}".format(ai_engine, ai_prio))

        if pid:
            xr = requests.get(
                "http://localhost:8000/api/exports/scan/{}?format=json".format(pid), timeout=30
            )
            pr = requests.get(
                "http://localhost:8000/api/reports/executive/{}/pdf".format(pid), timeout=30
            )
            print("EXPORT   -> json={}/{}B  exec_pdf={}/{}B".format(
                xr.status_code, len(xr.content),
                pr.status_code, len(pr.content)))
            print("PROJECT  -> persisted id={}...".format(pid[:12]))

    finally:
        await lab.stop()
        print("DONE")


asyncio.run(main())
