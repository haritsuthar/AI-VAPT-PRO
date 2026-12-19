# Testing Documentation

## Test Suites

All tests live in `backend/tests/`. Run from the `backend/` directory with the virtual environment activated.

### Quick run (Phases 4–8, 77 tests)
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\backend
venv\Scripts\python.exe -m pytest tests/test_phase4_modules.py tests/test_phase5_web_scan.py tests/test_phase6_intel.py tests/test_phase8_reporting_db.py -v
```
Expected: **77 passed** (6 deprecation warnings — harmless)

### Individual suites

| File | Tests | Coverage |
|------|-------|---------|
| `test_phase4_modules.py` | 19 | Authorization gate (allow/deny matrix), fallback port scanner (live listener), banner parser, RDAP parser, technology fingerprint detection (live server), FP database |
| `test_phase5_web_scan.py` | 29 | URL-form authorization, CWE mapping (9 cases), remediation presence, normalizer schema (status/CVSS/alias), simple engine end-to-end against VulnLab (SQLi/XSS/redirect/traversal/headers), XXE tester end-to-end, FP database integration |
| `test_phase6_intel.py` | 13 | NVD record parsing, CVE standardization and dedup, finding↔CVE correlation, AI analysis labels/disclaimer/no-invented-CVE, API key non-disclosure, live NVD query (skips on network failure) |
| `test_phase8_reporting_db.py` | 16 | Export formats (JSON/CSV/HTML/SARIF/XLSX with Phase 5/6 payloads), executive reporter (metrics/confirmed counts/AI fields), PDF generation, scope enforcer netloc/CIDR/wildcard matching, DB persistence + scan history + dashboard stats on isolated temp file |

---

## In-Process Vulnerable Lab (`tests/web_lab.py`)

An asyncio TCP server bound to `127.0.0.1` on a random ephemeral port used by all web scanning tests. Deliberately vulnerable behaviors:

| Endpoint | Behavior |
|----------|---------|
| `/?q=` | Reflects `q` (XSS signal) |
| `/search?q=` | SQL error when value contains `'` or ` OR ` |
| `POST /login` | SQL error when body contains `'` |
| `/redirect?next=` | 302 to any absolute URL (open redirect) |
| Any path with `../` | Returns passwd-style content (path traversal) |
| `POST /xml` | Echoes `&entity;` or `<!ENTITY>` back (XXE echo + error) |
| All responses | No security headers (missing header findings) |

The lab is **only ever bound to 127.0.0.1** and is shut down after each test.

---

## Live Evidence Scripts

Retained in `backend/tests/` for reproducibility:

| Script | What it demonstrates |
|--------|---------------------|
| `phase4_evidence.py` | Authorization verdicts, real recon (example.com), RDAP, tech fingerprint, port scan of 127.0.0.1, full API scan lifecycle |
| `phase5_evidence.py` | Authorization URL-form, simple engine on VulnLab, XXE tester, orchestrator, API scan with finding schema check |
| `phase6_evidence.py` | Live CVE scan (NVD/CIRCL/GitHub), record integrity, finding↔CVE correlation, AI analysis output, end-to-end API |
| `phase7_evidence.py` | Frontend serving, dashboard/projects API calls, scan lifecycle renderer-shape check, all export format verification |
| `phase8_evidence.py` | Full 12-point testing matrix: health, frontend, connectivity, persistence, recon, ports, web assessment, CVE, AI, reporting, error handling, authorization |
| `phase8_postfix_check.py` | Confirms orchestrator injection + XSS phases execute after scope-enforcer fix |

Run any evidence script with the backend running:
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\backend
venv\Scripts\python.exe run.py          # start backend first
venv\Scripts\python.exe tests\phase8_evidence.py
```

---

## Test Strategy

### What the tests assert

**Unit tests (Phases 4–8):** No network access to external hosts. Vulnerable behaviors provided by the in-process lab or by fixture payloads.

**Integration evidence scripts:** Network access to public advisory APIs (NVD, CIRCL, GitHub) and RDAP. These intentionally skip gracefully when the network is unavailable.

### What is not covered by automated tests

- Interactive browser session (no headless browser test written)
- Nmap SYN/UDP/OS detection (nmap not installed on the test host — fallback engine covers connect scans)
- SearchSploit (not installed on the test host)
- Remote AI provider path (tested only by the API-key non-disclosure test with a deliberately unreachable URL)
- Scheduler / webhook delivery at real intervals
- Docker deployment

### Inherited pre-existing test failures

`test_database.py`, `test_scope_manager.py`, and several others in the original `vapt-toolkit-master` test set were written against a phantom DB API and ScopeManager method signatures that never existed. These failures were present before Phase 3 and are unchanged — not regressions from integration work. They are documented in the Phase 3 report.

---

## Running with Coverage

```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\backend
venv\Scripts\python.exe -m pytest tests/test_phase4_modules.py tests/test_phase5_web_scan.py tests/test_phase6_intel.py tests/test_phase8_reporting_db.py --cov=scanner --cov=server --cov-report=html:htmlcov --cov-fail-under=0
# Open htmlcov/index.html to see per-module coverage
```
