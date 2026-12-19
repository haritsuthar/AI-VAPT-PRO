# Project Limitations

This document records all known limitations honestly. Claims of capability that are not backed by working source code are excluded from this project.

---

## Scanner Limitations

### nmap absent on the development host
nmap is not installed in the development environment used to build and test this platform. All port scanning tests run against the built-in Python asyncio connect scanner (`scanner/fallback_port_scanner.py`). Connect-only scans mean:
- No SYN, UDP, aggressive, or OS detection scans possible without nmap
- No NSE script output
- Product/version detection is HTTP-banner-only
- Results carry `engine: "python-connect-fallback"` and `nmap_available: false` in every output

**Mitigation:** Install nmap and restart the backend — zero code changes required.

### CVE correlation is keyword-based
CVE records are fetched using service/product keywords derived from port scan output or OSINT data. This produces both false positives (advisories for unrelated products matching the same keyword) and false negatives (advisories for products whose keyword is not in the lookup basis). Every record therefore carries:
- An explicit `evidence` string describing the lookup basis
- A "Verify applicability: match the affected component and version against the target inventory before acting"

**What is not provided:** Version-aware CPE matching against the NVD's CPE dictionary (would reduce false positives significantly — deferred).

### Orchestrator injection/XSS depend on surface mapper parameter extraction
The 13-phase web scanner only tests parameters that the surface mapper extracts during crawl. Static sites, JavaScript-rendered pages, and endpoints with no visible URL parameters will show fewer findings than a manually-guided assessment. This is expected behavior for automated tools.

### SearchSploit not available
ExploitDB/SearchSploit is not installed on the test host. The CVE scanner gracefully reports `searchsploit_available: false` and continues with NVD/CIRCL/GitHub. Install `exploitdb` in WSL to enable it.

### WHOIS/RDAP is domain-only
IP address targets do not have RDAP entries. The recon module correctly skips WHOIS for IP targets and states this in a progress message.

---

## Security Limitations

### No user authentication
Neither project (AI-VAPT-main or vapt-toolkit-master) implemented user authentication. The merged platform has API key authentication for programmatic access but no session-based login UI. Anyone who can reach port 8000 can initiate scans.

**Mitigation for production:** Place behind a reverse proxy (nginx + OAuth2 proxy or similar) before any public deployment.

### CORS origins
Default CORS includes `localhost:5173` and `localhost:3000`. For production, set `CORS_ORIGINS` explicitly to your actual frontend domain and remove the localhost entries.

### SQLite concurrency
SQLite supports only one writer at a time. Under concurrent scan workloads (many simultaneous scans), database writes may queue. For multi-user production use, migrate to PostgreSQL.

### No rate limiting on the scan endpoint
`POST /api/scan` can be called repeatedly without restriction. API key rate limiting (100 requests/minute) applies to authenticated calls, but unauthenticated calls to scan endpoints are not rate-limited.

---

## AI Analysis Limitations

### No trained model — deterministic templates only
The AI analysis engine (`scanner/ai_analysis.py`) is a rule-based template system over scanner output. It does not perform semantic reasoning, cannot identify novel attack patterns, and cannot adapt to target-specific context. Every output is labelled `generated_by: "rule-based-analysis-engine"` and `model_claim: "none"`.

### Remote LLM integration is untested beyond failure path
The optional remote LLM path (`AI_PROVIDER` / `AI_API_KEY`) is structurally implemented and the API-key non-disclosure property is tested. The actual LLM response path was not tested against a live provider. The fallback to the deterministic engine is tested.

### CVE explainers may reference unapplicable advisories
AI explainers are generated for every CVE record in the intelligence payload, including records that the correlation engine could not definitively link to the target. The "Verify applicability" line is present in every CVE explanation precisely because of this.

---

## Reporting Limitations

### SARIF uses utcnow() (deprecated in Python 3.13)
`scanner/reporters/sarif_reporter.py` calls `datetime.utcnow()` which is deprecated in Python 3.13 and will raise in Python 3.14. The fix is trivial (`datetime.now(timezone.utc)`) but touches the reference codebase's reporter.

### Template engine requires a live database connection
`scanner/reporters/template_engine.py` stores templates in SQLite. Custom template creation/rendering requires the backend to be running.

---

## Testing Limitations

### No browser automation
Frontend correctness is validated through API payload shape assertions and manual verification. No headless browser test (Playwright/Cypress) was written.

### Pre-existing test failures unchanged
`test_database.py` (31 failures), `test_scope_manager.py` (27 failures), and others from the original `vapt-toolkit-master` test set target a phantom DB API and ScopeManager methods that never existed in the actual source code. These are not regressions — they predate Phase 3 integration and are documented in the Phase 3 report.

---

## Deployment Limitations

### Not production-ready without additional hardening
This platform has not been validated for production deployment. Specifically not validated:
- TLS certificate management
- Persistent process management (systemd, supervisord)
- Backup and restore procedures
- Multi-user access control
- Security hardening of the host OS
- Performance under concurrent multi-user load
- Docker image security scanning

Do not expose port 8000 directly to the internet without the above mitigations in place.
