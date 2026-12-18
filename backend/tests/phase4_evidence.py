"""
Phase 4 live execution evidence.

Runs each Phase 4 capability for real and prints structured results:
  1. Authorization gate verdicts (including a denied public target)
  2. Reconnaissance: passive subdomain sources + DNS resolution (example.com,
     bounded 4-entry wordlist) — DNS/OSINT queries only, nothing intrusive
  3. WHOIS/RDAP registration lookup (example.com)
  4. Technology fingerprint (http://127.0.0.1:8000 — our own backend)
  5. Port scan via the real fallback TCP connect engine (127.0.0.1)
  6. End-to-end API scan: validate → start → poll status → persisted project

Run with the backend already running on port 8000:
    venv\\Scripts\\python.exe tests\\phase4_evidence.py
"""

import asyncio
import json
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).parent.parent
sys.path.insert(0, str(BACKEND))

API = "http://127.0.0.1:8000"
PASSIVE_LAB_DOMAIN = "example.com"   # IANA-reserved documentation domain
PORT_LAB_TARGET = "127.0.0.1"        # our own backend process


def banner(title):
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


async def main():
    import requests

    # ── 1. Authorization gate ────────────────────────────────────────────────
    banner("[1] AUTHORIZATION GATE VERDICTS")
    from scanner.authorization import authorize_target
    for target, scope in [(PORT_LAB_TARGET, None), ("192.168.1.50", None),
                          ("203.0.113.10", None), ("example.com", None),
                          ("sub.example.com", ["example.com"]),
                          ("unrelated.org", ["example.com"])]:
        ok, reason = authorize_target(target, scope)
        print(f"  target={target!r:28} scope={scope} -> {'ALLOW' if ok else 'DENY ':5} | {reason[:90]}")

    # ── 2. Reconnaissance (passive sources + DNS only) ────────────────────────
    banner(f"[2] RECONNAISSANCE — {PASSIVE_LAB_DOMAIN} (passive/DNS only)")
    from scanner.recon import ReconScanner, _root_info
    root = await _root_info(PASSIVE_LAB_DOMAIN)
    print(f"  DNS root records: A={root.get('a')} NS={root.get('ns')} MX={root.get('mx')}")
    wl = Path(tempfile.gettempdir()) / "p4_tiny_wordlist.txt"
    wl.write_text("www\nmail\napi\ndev\n", encoding="utf-8")
    recon = ReconScanner(PASSIVE_LAB_DOMAIN, wordlist="custom",
                         custom_wordlist_path=str(wl))
    res = await recon.run(progress_cb=None)
    subs = res.get("subdomains", [])
    print(f"  passive sources returned {res.get('passive_found')} candidate name(s)")
    print(f"  resolved live subdomains ({len(subs)}):")
    for s in subs[:6]:
        print(f"    - {s['subdomain']:28} ips={s['ipv4']} cdn={s['cdn'] or '-'}")

    # ── 3. WHOIS / RDAP ──────────────────────────────────────────────────────
    banner(f"[3] WHOIS / RDAP — {PASSIVE_LAB_DOMAIN}")
    from scanner.whois_lookup import WhoisLookup
    whois = await WhoisLookup(PASSIVE_LAB_DOMAIN).run()
    if whois.get("error"):
        print(f"  lookup unavailable: {whois['error']}")
    else:
        ev = whois.get("events", {})
        print(f"  registrar : {whois.get('registrar')}")
        print(f"  registered: {ev.get('registration')}")
        print(f"  expires   : {ev.get('expiration')}")
        print(f"  status    : {whois.get('status')}")
        print(f"  nameservers: {', '.join(whois.get('nameservers', []))}")

    # ── 4. Technology fingerprint (our own backend) ────────────────────────────
    banner(f"[4] TECHNOLOGY FINGERPRINT — {API}")
    from scanner.tech_fingerprint import TechFingerprint
    tech = await TechFingerprint(f"{API}/api/health").run()
    if tech.get("error"):
        print(f"  unreachable: {tech['error']} (is the backend running?)")
    else:
        print(f"  HTTP status: {tech.get('http_status')}")
        for t in tech["technologies"]:
            print(f"  - {t['name']:38} [{t['confidence']}] evidence: {t['evidence'][:70]}")

    # ── 5. Port scan — real TCP connect fallback engine ───────────────────────
    banner(f"[5] PORT SCAN — {PORT_LAB_TARGET} (python TCP connect engine)")
    from scanner.fallback_port_scanner import FallbackPortScanner
    ports_res = await FallbackPortScanner(PORT_LAB_TARGET, port_range="top-100").run()
    print(f"  engine    : {ports_res['engine']}")
    print(f"  scan note: {ports_res['scan_args']}")
    print(f"  open ports: {len(ports_res['open_ports'])}")
    for p in ports_res["open_ports"]:
        print(f"    {p['port']}/tcp {p['state']:6} service={p['service']:<12} "
              f"product={p['product'] or '-':<10} version={p['version'] or '-'}")

    # ── 6. End-to-end API scan lifecycle ──────────────────────────────────────
    banner("[6] END-TO-END API SCAN — POST /api/scan on 127.0.0.1")
    try:
        health = requests.get(f"{API}/api/health", timeout=5)
        print(f"  /api/health -> {health.status_code}")
    except Exception as exc:
        print(f"  backend unreachable ({exc}) — skipping API lifecycle evidence")
        return

    v = requests.post(f"{API}/api/scan/validate", json={
        "target": PORT_LAB_TARGET, "ports": True, "recon": True,
        "scan_classification": "active", "port_range": "top-100",
    }, timeout=10)
    print(f"  validate -> {v.status_code}: {json.dumps(v.json())[:220]}")

    denied = requests.post(f"{API}/api/scan/validate", json={
        "target": "203.0.113.10", "ports": True, "scan_classification": "active",
    }, timeout=10)
    print(f"  validate (unauthorized public IP) -> {denied.status_code}: {json.dumps(denied.json())[:200]}")

    started = requests.post(f"{API}/api/scan", json={
        "target": PORT_LAB_TARGET, "ports": True, "recon": True,
        "scan_classification": "active", "port_range": "top-100",
        "project_name": "Phase 4 Evidence — localhost lab",
    }, timeout=10)
    print(f"  start    -> {started.status_code}: {started.json()}")
    scan_id = started.json().get("scan_id")
    if not scan_id:
        print("  !! scan did not start")
        return

    import time
    status = None
    for _ in range(90):
        await asyncio.sleep(1)
        status = requests.get(f"{API}/api/scan/{scan_id}/status", timeout=5).json()
        print(f"  status   -> {status.get('status'):8} events={status.get('events_count')}")
        if status.get("status") in ("done", "error", "stopped"):
            break

    stream = requests.get(f"{API}/api/scan/{scan_id}/stream", stream=True, timeout=30)
    events = []
    try:
        for line in stream.iter_lines(decode_unicode=True):
            if line and line.startswith("data: "):
                events.append(json.loads(line[6:]))
            if status.get("status") != "running":
                # stream closes itself once the scan finishes
                pass
    except Exception:
        pass
    kinds = {}
    for e in events:
        kinds[e.get("event")] = kinds.get(e.get("event"), 0) + 1
    print(f"  streamed {len(events)} SSE event(s): {kinds}")
    for e in events:
        if e.get("event") in ("module_error", "error"):
            print(f"    !! {e}")

    projects = requests.get(f"{API}/api/projects", timeout=5).json()
    match = [p for p in projects if p.get("target") == PORT_LAB_TARGET]
    if match:
        p0 = match[0]
        print(f"  persisted project id={p0['id'][:8]}… scans={p0['scan_count']} "
              f"summary={json.dumps(p0.get('summary', {}))[:200]}")
        detail = requests.get(f"{API}/api/projects/{p0['id']}", timeout=5).json()
        results = detail.get("results", {})
        port_block = results.get("ports", {})
        recon_block = results.get("recon", {})
        tech_block = results.get("tech", {})
        print(f"  stored results: ports={len(port_block.get('open_ports', []))} "
              f"engine={port_block.get('engine', 'nmap')} "
              f"technologies={len(tech_block.get('technologies', []))} "
              f"whois={'yes' if recon_block.get('whois') else 'no'} "
              f"subdomains={len(recon_block.get('subdomains', []))}")
    else:
        print("  !! no persisted project found for the lab target")

    banner("PHASE 4 EVIDENCE COMPLETE")


if __name__ == "__main__":
    asyncio.run(main())
