# Scanner Documentation

## Module Reference

### Reconnaissance (`scanner/recon.py`)
Subdomain enumeration and passive DNS analysis.

**Sources (all passive, no intrusive packets):**
- crt.sh Certificate Transparency
- HackerTarget API
- RapidDNS scrape
- DNS brute-force using SecLists wordlists (small/medium/large presets)

**Output per subdomain:** IPv4, IPv6, CNAME chain, CDN detection (49 providers), source label.

**Additional outputs:** Root domain A/NS/MX records, WHOIS/RDAP registration data.

**Configuration:**
```python
ReconScanner(domain="example.com", wordlist="medium")
# wordlist presets: "ctf" (180 names) | "medium" (5000) | "large" (20000)
```

Download large wordlists:
```python
from scanner.recon import download_wordlists
import asyncio
asyncio.run(download_wordlists())
```

---

### Port Scanner (`scanner/port_scanner.py`)
nmap wrapper with extensive configuration.

**Scan types:** `connect` (default) · `syn` · `udp` · `syn_udp` · `aggressive`

**Port range presets:** `top-100` · `top-1000` · `top-5000` · `full` (1-65535)

**NSE script presets:** `default` · `banner` · `vuln` · `safe` · `discovery` · `http` · `ssl` · `smb` · `ftp` · `ssh` · `smtp` · `dns`

**Additional options:** OS detection (-O), version detection (-sV intensity 7), traceroute, timing T0-T5, skip ping (-Pn), custom extra flags.

**WSL support:** Automatically uses WSL nmap on Windows when the native binary is absent.

---

### Fallback Port Scanner (`scanner/fallback_port_scanner.py`)
Pure Python asyncio TCP connect scanner. Activated automatically when nmap is unavailable.

**Capabilities:** Open port detection, HTTP banner grabs (Server header / product + version extraction), reverse hostname lookup.

**Limitations (always labelled in output):** Connect scans only; no SYN/UDP; no OS detection; no NSE scripts. Results carry `engine: "python-connect-fallback"` and `nmap_available: false`.

---

### Technology Fingerprint (`scanner/tech_fingerprint.py`)
Single HTTP GET against the target. Derives detections from:
- `Server` / `X-Powered-By` / `X-AspNet-Version` headers
- `Set-Cookie` markers (PHPSESSID, JSESSIONID, laravel_session, etc.)
- Body markers (`<meta name="generator">`, `wp-content`, `cdn-cgi/`, jQuery version)

Every detection carries its evidence string and confidence level.

---

### CVE Scanner (`scanner/cve_scanner.py` + `scanner/cve_intel.py`)
Multi-source CVE correlation.

**Sources:** NVD 2.0 API · CIRCL CVE Search · GitHub Security Advisories · ExploitDB/SearchSploit (local, when installed)

**Lookup strategy:** Keywords from open ports/services (active scans) or OSINT domain/org names (passive scans).

**Rate limiting:** 6 s/query without NVD key; 0.6 s/query with key (set `NVD_API_KEY` in `.env`).

**Normalization (`cve_intel.py`):**
- Severity casing normalized; derived from CVSS score when provider omits it
- CVSS block carries provenance: `source: "provider:nvd"` / `"provider:github"` / `"none"`
- CWE extracted only when the advisory text states it explicitly
- Each record includes lookup-basis evidence and an applicability-verification note

**Finding correlation:** Token-overlap matching between CVE lookup-basis text and finding context. Every link carries a "verify applicability" reason. Correlated CVSS is labelled `source: "cve-correlated"`.

---

### Web Vulnerability Scanner

#### Simple engine (`scanner/web_scanner.py`)
Lightweight multi-depth scanner. Depth 1: homepage only. Depth 2: crawl + security headers. Depth 3: path traversal + header injection.

**Tests:** URL-parameter SQLi, XSS, open redirect; form-based SQLi, XSS; security headers; path traversal.

#### Full orchestrator (`scanner/web/web_scanner_orchestrator.py`)
13-phase pipeline. Each phase is independently toggleable.

| Phase | Module | Vulnerabilities |
|-------|--------|----------------|
| 1 | surface_mapper | Endpoint/parameter discovery |
| 2 | injection_tester | SQLi (error/time/boolean), Command, NoSQL, LDAP |
| 3 | xss_tester | Reflected, Stored, DOM XSS (context-aware) |
| 4 | auth_tester | Weak credentials, session fixation, JWT/SAML |
| 5 | access_control_tester | IDOR, privilege escalation |
| 6 | csrf_ssrf_tester | CSRF token absence, SSRF probes |
| 7 | file_misconfig_tester | File upload, path traversal (6 bypass families) |
| 8 | SecurityMisconfigurationTester | Missing headers, debug endpoints, directory listing |
| 8b | xxe_tester | XXE (error-based + reflection, safe payloads) |
| 9 | sensitive_data_tester | PII, secrets, data exposure |
| 10 | business_logic_tester | Logic flaws |
| 11 | ratelimit_tester | Rate limiting / abuse |
| 12 | — | Report aggregation |

**Safety constraints for all web modules:**
- No destructive payloads (no data writes, no billion-laughs, no exfiltration channel)
- Scope enforcer applied to every URL before probing
- Rate limiting delay between requests
- Findings require observable evidence (reflected payload, SQL error, header absence, etc.)
- False positive patterns database applied — matches downgrade to `suspected`, never silently removed

---

### WHOIS / RDAP (`scanner/whois_lookup.py`)
Passive RDAP lookup using the `rdap.org` redirector + registry-specific fallbacks (Verisign for .com/.net, PIR for .org). Applies only to domain targets. Returns registrar, registration/expiry dates, nameservers, and status locks — strictly from registry data, nothing invented.

---

### Authorization Gate (`scanner/authorization.py`)
Deny-by-default for active scanning of public targets.

**Always allowed (no configuration needed):**
- Loopback: `127.0.0.0/8`, `::1`
- RFC1918 private: `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`, `fe80::/10`
- URL targets with loopback/private hosts

**Public targets require one of:**
1. `scope` list in the scan request (domain, IP, CIDR)
2. `AUTHORIZED_SCOPE` environment variable
3. `AUTHORIZED_SCOPE=*` to disable (lab/CTF only)

**Passive scans are never gated** — they send no intrusive packets.

---

### AI Analysis Engine (`scanner/ai_analysis.py`)
Deterministic rule-based engine. No neural network, no trained model — clearly labelled in every output.

**Outputs:**
- `prioritized_findings`: ranked by severity + confidence + CVSS + confirmed/CVE bonuses
- `cve_explanations`: per-record narrative built verbatim from record fields with "Verify applicability" line
- `executive_summary`: confirmed/suspected counts, severity split, top 3 priorities, CVE totals, technologies, basis statement
- `report_outline`: six-section structure referencing real finding IDs

**Honesty invariants (all tested):**
- `generated_by: "rule-based-analysis-engine"` always set
- `model_claim`: explicitly states no trained model
- `disclaimer` separates AI text from scanner evidence
- API key never appears in output, logs, or error messages
- Zero CVE IDs, CVSS scores, severities, or CWEs generated by this layer
