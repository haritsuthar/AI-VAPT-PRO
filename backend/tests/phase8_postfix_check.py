"""Phase 8 post-fix confirmation: full health payload + orchestrator injection/XSS phases."""

import asyncio
import json
import sys
from pathlib import Path

BACKEND = Path(__file__).parent.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(BACKEND / "tests"))

API = "http://127.0.0.1:8000"


async def main():
    import requests
    from tests.web_lab import VulnLab

    lab = await VulnLab().start()
    try:
        h = requests.get(f"{API}/api/health", timeout=5)
        hj = h.json()
        print(f"health -> {h.status_code} status={hj.get('status')} "
              f"db_ok={(hj.get('database') or {}).get('ok')} "
              f"nmap={(hj.get('tools') or {}).get('nmap', {}).get('available')} "
              f"keys={sorted(hj.keys())}")

        body = {
            "target": lab.url, "scope": [lab.netloc],
            "scan_classification": "active", "recon": False, "ports": False,
            "cve": False, "web": False, "web_vulnerability_scan": True,
            "web_depth": 3,
            "web_test_injection": True, "web_test_xss": True,
            "web_test_auth": False, "web_test_idor": False,
            "web_test_csrf_ssrf": False, "web_test_file_upload": True,
            "web_test_misconfiguration": True, "web_test_sensitive_data": False,
            "web_test_business_logic": False, "web_test_rate_limiting": False,
            "web_test_xxe": True,
            "project_name": "Phase 8 post-fix — orchestrator injection/XSS lab",
        }
        started = requests.post(f"{API}/api/scan", json=body, timeout=10).json()
        scan_id = started["scan_id"]
        status = {}
        for _ in range(300):
            await asyncio.sleep(1)
            status = requests.get(f"{API}/api/scan/{scan_id}/status", timeout=5).json()
            if status.get("status") in ("done", "error", "stopped"):
                break
        events = []
        stream = requests.get(f"{API}/api/scan/{scan_id}/stream", stream=True, timeout=330)
        try:
            for line in stream.iter_lines(decode_unicode=True):
                if line and line.startswith("data: "):
                    events.append(json.loads(line[6:]))
        except Exception:
            pass
        wv = next((e["data"] for e in events if e.get("event") == "web_vulnerabilities"), {}) or {}
        names = sorted({f["name"] for f in wv.get("findings", [])})
        print(f"scan final={status.get('status')} findings={wv.get('total_findings')} "
              f"status={json.dumps((wv.get('summary') or {}).get('by_status'))}")
        print(f"finding names: {names}")
        print(f"orchestrator SQLi present: {'SQL Injection' in names}")
        print(f"orchestrator XSS present: {'Cross-Site Scripting' in names}")

        pid = next((e for e in events if e.get("event") == "done"), {}).get("project_id")
        if pid:
            x = requests.get(f"{API}/api/exports/scan/{pid}?format=json", timeout=30)
            p = requests.get(f"{API}/api/reports/executive/{pid}/pdf", timeout=30)
            print(f"exports post-fix: json={x.status_code}/{len(x.content)}B exec_pdf={p.status_code}/{len(p.content)}B")
    finally:
        await lab.stop()


if __name__ == "__main__":
    asyncio.run(main())
