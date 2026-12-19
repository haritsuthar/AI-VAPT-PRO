"""Scan execution service with notification and webhook handling."""

import asyncio
import logging
from datetime import datetime
from typing import Optional

from scanner.recon import ReconScanner
from scanner.port_scanner import PortScanner
from scanner.cve_scanner import CVEScanner
from scanner.web_scanner import WebScanner
from scanner.web.web_scanner_orchestrator import WebVulnerabilityScanner, WebScanConfiguration
from scanner.web.finding_normalizer import standardize_web_results
from scanner.cve_intel import standardize_cve_results, correlate_findings
from scanner.ai_analysis import AiAnalysisEngine
from scanner.scope import validate_scope, get_scope_summary
from scanner.authorization import authorize_target
from scanner.whois_lookup import WhoisLookup
from scanner.tech_fingerprint import TechFingerprint
from scanner.fallback_port_scanner import FallbackPortScanner
from scanner.notifications import get_notification_manager
from scanner.webhooks import get_webhook_manager, WebhookEvent
from database import save_project

logger = logging.getLogger(__name__)
notification_manager = get_notification_manager()
webhook_manager = get_webhook_manager()


def _should_send_notification(
    severity: str,
    finding_type: str,
    config: dict
) -> bool:
    """Check if a finding should trigger a notification based on config."""
    severity_levels = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    
    # Check severity filter
    if config['severity_filter'] != 'all':
        min_severity = severity_levels.get(config['severity_filter'], 0)
        finding_severity = severity_levels.get(severity.lower(), 0)
        if finding_severity < min_severity:
            return False
    
    # Check finding type filter
    if config['finding_types'] != 'all':
        if finding_type not in config['finding_types']:
            return False
    
    return True


async def _send_notification_for_finding(
    state,
    finding_title: str,
    finding_details: dict,
    severity: str = "high",
    finding_type: str = "finding"
):
    """Send notification for a finding if it matches the config."""
    if not _should_send_notification(severity, finding_type, state.notification_config):
        return
    
    channels = state.notification_config.get('channels', ['desktop'])
    email = state.notification_config.get('email')
    
    await notification_manager.send_finding_notification(
        finding_title=finding_title,
        finding_details=finding_details,
        severity=severity,
        finding_type=finding_type,
        recipient_email=email,
        channels=channels
    )


async def _execute_scan(state):
    """Execute a complete vulnerability scan with all modules."""
    from scanner.scope import validate_scope
    from database import save_project
    
    # Build a lightweight ScanRequest-like object from the state config dict.
    # Using a simple namespace so attribute access works uniformly.
    class ScanRequest:
        def __init__(self, **kwargs):
            for k, v in kwargs.items():
                setattr(self, k, v)

        def dict(self):
            return self.__dict__
    
    req = ScanRequest(**state.config)
    results: dict = {}

    def push(event: str, **kwargs):
        state.events.append({"event": event, **kwargs})

    async def push_progress(msg: str):
        push("progress", message=msg)

    try:
        push("start", target=req.target, scan_type=req.scan_classification)
        
        # Trigger webhook for scan start (non-blocking)
        try:
            await asyncio.wait_for(
                webhook_manager.trigger_webhook(
                    WebhookEvent(
                        event_type="scan_started",
                        scan_id=state.scan_id,
                        data={
                            "target": req.target,
                            "scan_type": req.scan_classification,
                        }
                    )
                ),
                timeout=5.0
            )
        except asyncio.TimeoutError:
            logger.warning(f"Webhook trigger timeout for scan {state.scan_id}")
        except Exception as webhook_err:
            logger.warning(f"Webhook trigger failed: {webhook_err}")
        
        # Authorization gate for ACTIVE (intrusive) scanning.
        # Passive scans never reach this branch and are never gated.
        is_active = req.scan_classification == "active"
        if is_active or req.ports or req.web:
            authorized, reason = authorize_target(req.target, req.scope)
            if not authorized:
                error_msg = f"Authorization denied: {reason}"
                push("module_error", module="authorization", message=error_msg)
                state.status = "error"
                raise ValueError(error_msg)
            push("progress", message=f"✓ Target authorized — {reason}")
        # Optional strict scope list check (narrower than authorization)
        if req.scope:
            if not validate_scope(req.target, req.scope):
                error_msg = f"Target '{req.target}' is NOT in authorized scope. {get_scope_summary(req.scope)}"
                push("module_error", module="scope", message=error_msg)
                state.status = "error"
                raise ValueError(error_msg)
            push("progress", message=f"✓ Target verified in scope. {get_scope_summary(req.scope)}")
        
        # Determine which modules to run based on scan classification
        is_passive = req.scan_classification == "passive"
        is_hybrid = req.scan_classification == "hybrid" or req.full_scan

        if (req.recon or req.full_scan or is_passive or is_hybrid) and state.status != "stopped":
            push("module_start", module="recon")
            try:
                scanner = ReconScanner(req.target, wordlist=req.recon_wordlist)
                results["recon"] = await scanner.run(progress_cb=push_progress)

                # WHOIS/RDAP registration lookup — domains only, passive
                try:
                    from scanner.scope import normalize_target
                    try:
                        _norm, _ttype = normalize_target(req.target)
                    except ValueError:
                        _ttype = None
                    if _ttype in ("domain", "url"):
                        whois_result = await WhoisLookup(req.target).run()
                        if whois_result.get("error"):
                            push("progress", message=f"[recon] WHOIS unavailable: {whois_result['error']}")
                        else:
                            results["recon"]["whois"] = whois_result
                            push("progress", message=(
                                "[recon] WHOIS/RDAP: registrar={registrar} registered={registered}".format(
                                    registrar=whois_result.get("registrar") or "n/a",
                                    registered=whois_result.get("events", {}).get("registration", "n/a"),
                                )
                            ))
                    else:
                        push("progress", message="[recon] WHOIS skipped — target is an IP address, RDAP is domain-based.")
                except Exception as e:
                    push("progress", message=f"[recon] WHOIS lookup failed: {e}")

                push("recon", data=results["recon"])
            except Exception as e:
                push("module_error", module="recon", message=str(e))

        # CONSTRAINT: Passive scans NEVER run port or web scanning
        if is_passive:
            push("progress", message="[PASSIVE SCAN] Skipping port scanning (intrusive). Only OSINT and CVE lookups.")
        
        if (req.ports or req.full_scan or is_active or is_hybrid) and not is_passive and state.status != "stopped":
            push("module_start", module="ports")
            try:
                loop = asyncio.get_event_loop()
                version_detect = req.version_detect or (req.cve or req.full_scan)
                port_scanner = PortScanner(
                    target=req.target,
                    port_range=req.port_range,
                    version_detect=version_detect,
                    scan_type=req.scan_type,
                    os_detect=req.os_detect,
                    script=req.port_script,
                    timing=req.port_timing,
                    skip_ping=req.skip_ping,
                    extra_flags=req.port_extra_flags,
                )
                state.port_scanner = port_scanner
                push("progress", message=f"Launching nmap on {req.target} (range: {req.port_range}, type: {req.scan_type})…")
                results["ports"] = await loop.run_in_executor(None, port_scanner.run)
                state.port_scanner = None

                # Fallback engine: if nmap is unavailable, run the real
                # Python asyncio connect scanner instead of failing.
                ports_error = results["ports"].get("error", "")
                if ports_error and "nmap" in ports_error.lower():
                    push("progress", message=(
                        "nmap not installed on this host — falling back to the built-in "
                        "Python TCP connect scanner (connect scans only, no OS/NSE detection)."
                    ))
                    fb = FallbackPortScanner(target=req.target, port_range=req.port_range)
                    results["ports"] = await fb.run(progress_cb=push_progress)

                logger.info(f"[SERVER] Port scan completed for {req.target}, found {len(results['ports'].get('open_ports', []))} ports")
                if state.status == "stopped":
                    push("module_error", module="ports", message="Stopped by user.")
                else:
                    logger.info(f"[SERVER] Pushing 'ports' event with {len(results['ports'].get('open_ports', []))} ports to frontend")
                    push("ports", data=results["ports"])
                    
                    # Send notifications for critical open ports
                    open_ports = results["ports"].get("open_ports", [])
                    for port in open_ports:
                        port_num = port.get("port")
                        service = port.get("service", "unknown")
                        severity = "high" if service in ["ssh", "rdp", "telnet", "ftp"] else "medium"
                        
                        await _send_notification_for_finding(
                            state,
                            finding_title=f"Open Port Detected: {port_num}",
                            finding_details={
                                "port": port_num,
                                "protocol": port.get("protocol", "tcp"),
                                "service": service,
                                "version": port.get("version", "unknown"),
                                "target": req.target,
                            },
                            severity=severity,
                            finding_type="open_port"
                        )
            except Exception as e:
                push("module_error", module="ports", message=str(e))

        open_ports = (
            results.get("ports", {}).get("open_ports")
            or req.existing_ports
            or []
        )

        # Technology fingerprinting — one real HTTP GET against the target
        # (its own URL, or an HTTP port discovered by the port scan).
        if (req.recon or req.full_scan or is_passive or is_hybrid or req.ports) and state.status != "stopped":
            push("module_start", module="tech")
            try:
                from scanner.scope import normalize_target
                tech_url = None
                try:
                    _norm, _ttype = normalize_target(req.target)
                except ValueError:
                    _ttype = None
                if _ttype == "url":
                    tech_url = req.target
                else:
                    http_port = next(
                        (p["port"] for p in open_ports
                         if p.get("service", "") in ("http", "http-alt", "http-proxy", "https")),
                        None,
                    )
                    if http_port:
                        scheme = "https" if http_port in (443, 8443) else "http"
                        tech_url = f"{scheme}://{req.target}:{http_port}"
                    elif _ttype in ("domain", "ip"):
                        tech_url = f"http://{req.target}"

                tech_result = await TechFingerprint(tech_url).run()
                if tech_result.get("error"):
                    push("progress", message=f"[tech] fingerprint unavailable: {tech_result['error']}")
                else:
                    results["tech"] = tech_result
                    names = ", ".join(t["name"] for t in tech_result["technologies"]) or "none detected"
                    push("progress", message=f"[tech] technologies detected: {names}")
                    push("tech", data=tech_result)
            except Exception as e:
                push("module_error", module="tech", message=str(e))

        # CVE scanning works with both port data AND OSINT recon data
        if (req.cve or req.full_scan or is_passive or is_hybrid) and state.status != "stopped":
            push("module_start", module="cve")
            try:
                recon_data = results.get("recon") if is_passive else None
                cve_scanner = CVEScanner(open_ports=open_ports or [], recon_data=recon_data)
                raw_cve = await cve_scanner.run(progress_cb=push_progress)
                # Standardize every advisory record (severity casing, CVSS
                # provenance, CWE when stated, canonical references, remediation
                # pointers tied to advisory links, correlation basis evidence).
                results["cve"] = standardize_cve_results(raw_cve)
                push("cve", data=results["cve"])

                # Send notifications for critical CVEs — using standardized records
                for cve in results["cve"].get("records", []):
                    severity = str(cve.get("severity", "N/A")).lower()
                    if severity in ["critical", "high"]:
                        await _send_notification_for_finding(
                            state,
                            finding_title=f"CVE Found: {cve.get('cve_id', 'Unknown')}",
                            finding_details={
                                "cve_id": cve.get("cve_id", "Unknown"),
                                "severity": severity,
                                "cvss_score": (cve.get("cvss") or {}).get("score", "N/A"),
                                "cwe_id": cve.get("cwe_id", ""),
                                "description": cve.get("description", "")[:500],
                                "target": req.target,
                            },
                            severity=severity,
                            finding_type="cve"
                        )
            except Exception as e:
                push("module_error", module="cve", message=str(e))
        elif is_passive and not open_ports:
            push("progress", message="[PASSIVE SCAN] CVE lookup uses public OSINT data only. No direct port scanning.")

        # CONSTRAINT: Passive scans NEVER run web scanning
        if (req.web or req.full_scan) and not is_passive and state.status != "stopped":
            push("module_start", module="web")
            try:
                web_url = req.target
                if not web_url.startswith("http"):
                    http_ports = [p.get("port") for p in open_ports if p.get("proto") == "TCP" and p.get("port") in [80, 8000, 8080, 8009, 8180, 8888, 3000]]
                    if http_ports:
                        web_url = f"http://{req.target}:{http_ports[0]}"
                    else:
                        web_url = f"https://{req.target}"
                
                web_scanner = WebScanner(web_url, depth=req.web_depth)
                raw_web = await web_scanner.run(progress_cb=push_progress)
                # Normalize into the standardized finding schema (CWE, remediation,
                # confirmed/suspected status, confidence, honest CVSS labelling).
                results["web"] = standardize_web_results(raw_web, engine="simple")
                push("web", data=results["web"])
            except Exception as e:
                push("module_error", module="web", message=str(e))
        
        # Comprehensive Web Vulnerability Scanner — runs only when explicitly
        # requested (module toggle, full scan, or hybrid classification).
        # Bare 'active' classification no longer implies the full web suite.
        if (req.web_vulnerability_scan or req.full_scan or is_hybrid) and not is_passive and state.status != "stopped":
            push("module_start", module="web_vulnerabilities")
            try:
                web_url = req.target
                if not web_url.startswith("http"):
                    http_ports = [p.get("port") for p in open_ports if p.get("proto") == "TCP" and p.get("port") in [80, 8000, 8080, 8009, 8180, 8888, 3000]]
                    if http_ports:
                        web_url = f"http://{req.target}:{http_ports[0]}"
                    else:
                        web_url = f"https://{req.target}"
                
                web_config = WebScanConfiguration(
                    target_url=web_url,
                    scope=req.scope,
                    scope_strict=True,
                    override_robots_txt=req.override_robots_txt,
                    verify_ssl=True,
                    request_timeout=10.0,
                    depth=req.web_depth,
                    test_injection=req.web_test_injection,
                    test_xss=req.web_test_xss,
                    test_auth=req.web_test_auth,
                    test_idor=req.web_test_idor,
                    test_csrf_ssrf=req.web_test_csrf_ssrf,
                    test_file_upload=req.web_test_file_upload,
                    test_misconfiguration=req.web_test_misconfiguration,
                    test_sensitive_data=req.web_test_sensitive_data,
                    test_business_logic=req.web_test_business_logic,
                    test_rate_limiting=req.web_test_rate_limiting,
                    test_xxe=getattr(req, "web_test_xxe", True),
                    max_pages_to_crawl=50,
                    max_payloads_per_param=30,
                    rate_limit_delay=0.1,
                )
                
                push("progress", message="Starting comprehensive web vulnerability scanning (13 modules)...")
                
                loop = asyncio.get_event_loop()
                web_vuln_scanner = WebVulnerabilityScanner(web_config)
                
                async def run_web_scan():
                    return await loop.run_in_executor(None, web_vuln_scanner.run_scan)
                
                web_vuln_results = await run_web_scan()
                # Standardize every finding (name/severity/endpoint/evidence/CWE/
                # remediation/confidence/status/cvss-provenance) before storage.
                results["web_vulnerabilities"] = standardize_web_results(
                    web_vuln_results, engine="orchestrator")

                total_findings = results["web_vulnerabilities"]["total_findings"]
                high_severity = results["web_vulnerabilities"]["high_severity_count"]
                status_counts = results["web_vulnerabilities"]["summary"]["by_status"]
                push("progress", message=(
                    f"Web vulnerability scan complete: {total_findings} finding(s) "
                    f"({high_severity} high severity; "
                    f"{status_counts.get('confirmed', 0)} confirmed / "
                    f"{status_counts.get('suspected', 0)} suspected)"
                ))
                push("web_vulnerabilities", data=results["web_vulnerabilities"])

                # Send notifications for critical/high web vulnerabilities
                vulnerabilities = results["web_vulnerabilities"].get("findings", [])
                for vuln in vulnerabilities:
                    severity = str(vuln.get("severity", "medium")).lower()
                    if severity in ["critical", "high"]:
                        await _send_notification_for_finding(
                            state,
                            finding_title=f"Web Vulnerability: {vuln.get('name', 'Unknown')}",
                            finding_details={
                                "type": vuln.get("name", "Unknown"),
                                "severity": severity,
                                "status": vuln.get("status", "suspected"),
                                "cwe_id": vuln.get("cwe_id", ""),
                                "description": vuln.get("description", "")[:500],
                                "url": vuln.get("url", ""),
                                "target": req.target,
                            },
                            severity=severity,
                            finding_type="web_vulnerability"
                        )
                
            except Exception as e:
                push("module_error", module="web_vulnerabilities", message=str(e))

        # ── CVE↔finding correlation + AI-assisted analysis (Phase 6) ─────────
        # Runs whenever CVE intelligence or any web findings exist. Correlation
        # is token-overlap only and every link demands applicability
        # verification; AI text is explanatory and always disclaimed.
        web_findings = list(results.get("web_vulnerabilities", {}).get("findings", []))
        web_findings += list(results.get("web", {}).get("findings", []))
        if (results.get("cve") or web_findings) and state.status != "stopped":
            push("module_start", module="ai_analysis")
            try:
                intel = results.get("cve") or {"records": [], "total_cves": 0}
                if web_findings:
                    linkage = correlate_findings(
                        web_findings, intel, tech_result=results.get("tech"))
                    intel["finding_linkage"] = linkage
                    results["cve"] = intel
                    push("progress", message=(
                        f"[cve-intel] correlated CVE records onto "
                        f"{linkage['linked_findings']} finding(s) "
                        f"({linkage['links']} link(s)) — applicability must be verified"
                    ))
                    push("cve", data=intel)

                scan_meta = {
                    "target": req.target,
                    "scan_type": req.scan_classification,
                    "timestamp": datetime.now().isoformat(),
                    "modules_run": [m for m in ("recon", "ports", "cve", "web", "tech")
                                    if results.get(m)],
                    "technologies": [t.get("name") for t in
                                     (results.get("tech") or {}).get("technologies", [])],
                }
                ai_engine = AiAnalysisEngine()
                ai_payload = ai_engine.generate(web_findings, intel, scan_meta)
                results["ai_analysis"] = ai_payload
                push("progress", message=(
                    f"[ai] analysis generated ({ai_payload['generated_by']}); "
                    f"prioritized {len(ai_payload['prioritized_findings'])} finding(s), "
                    f"explained {len(ai_payload['cve_explanations'])} CVE record(s)"
                ))
                push("ai_analysis", data=ai_payload)
            except Exception as e:
                push("module_error", module="ai_analysis", message=str(e))

        if state.status != "stopped":
            name = (req.project_name or "").strip() or \
                   f"{req.target} — {req.scan_classification.title()} — {datetime.now().strftime('%b %d %H:%M')}"
            pid = save_project(name, req.target, state.config, results)
            state.project_id = pid
            state.project_name = name
            push("done", project_id=pid, project_name=name, scan_type=req.scan_classification)
            state.status = "done"
            
            # Trigger webhook events
            try:
                await asyncio.wait_for(
                    webhook_manager.trigger_webhook(
                        WebhookEvent(
                            event_type="scan_completed",
                            project_id=pid,
                            scan_id=state.scan_id,
                            data={
                                "target": req.target,
                                "scan_type": req.scan_classification,
                                "results_summary": {
                                    "cves": results.get("cve", {}).get("total_cves", 0),
                                    "ports": len(results.get("ports", {}).get("open_ports", [])),
                                    "subdomains": len(results.get("recon", {}).get("subdomains", [])),
                                    "web_vulns": results.get("web_vulnerabilities", {}).get("total_findings", 0),
                                }
                            }
                        )
                    ),
                    timeout=5.0
                )
            except (asyncio.TimeoutError, Exception) as webhook_err:
                logger.warning(f"Failed to trigger completion webhook: {webhook_err}")

    except asyncio.CancelledError:
        state.status = "stopped"
        push("stopped", message="Scan was cancelled.")
    except Exception as e:
        logger.exception(f"Scan execution error for {req.target}: {e}")
        state.status = "error"
        push("error", message=str(e))
        
        # Trigger webhook for scan failure
        try:
            await webhook_manager.trigger_webhook(
                WebhookEvent(
                    event_type="scan_failed",
                    scan_id=state.scan_id,
                    project_id=state.project_id,
                    data={
                        "target": req.target,
                        "error": str(e),
                        "scan_type": req.scan_classification,
                    }
                )
            )
        except Exception as webhook_err:
            logger.warning(f"Failed to trigger webhook: {webhook_err}")
