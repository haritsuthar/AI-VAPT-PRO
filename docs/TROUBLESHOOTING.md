# Troubleshooting Guide

## Backend fails to start

**Symptom:** `ModuleNotFoundError` on startup  
**Fix:** Activate the virtual environment before running.
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\backend
venv\Scripts\python.exe run.py        # Windows
venv/bin/python run.py                 # Linux / macOS
```

**Symptom:** `jinja2==3.2.0` not found during `pip install`  
**Fix:** Already corrected in `requirements.txt` to `jinja2==3.1.6`. If you see this, your `requirements.txt` may be from before Phase 3. Pull the latest version.

---

## Port 8000 already in use

```powershell
# Windows: find and stop the process
netstat -ano | findstr :8000
Stop-Process -Id <PID> -Force
```

Alternatively, change the port: set `VAPT_PORT=8001` in `.env` and update `CORS_ORIGINS` accordingly.

---

## Frontend not loading at http://localhost:8000

The backend serves the frontend from `../frontend/dist`. If that directory is missing or empty:
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\frontend
npm install
npm run build      # outputs to frontend/dist/
```
Restart the backend after building.

---

## Scans return "Authorization denied"

The authorization gate blocks active scanning of public targets by default. Authorize by one of:

1. Add the target to the scan's `scope` list in the UI (Authorized Scope textarea)
2. Set `AUTHORIZED_SCOPE=your-target.com` in `backend/.env`  
3. For lab environments: `AUTHORIZED_SCOPE=*` in `.env`

Passive scans (OSINT/DNS only classification) are never blocked.

---

## "nmap not found" warning

The platform uses the built-in Python TCP connect scanner automatically — results are labelled `engine: python-connect-fallback`. This is a limitation, not an error. Install nmap to enable the full engine:

**Windows:** `choco install nmap` or https://nmap.org/download.html  
**WSL:** `sudo apt install nmap`  
**Linux:** `sudo apt install nmap`

Restart the backend after installation.

---

## CVE lookup returns no results or times out

**Rate limiting:** Without an NVD API key, the NVD rate limit is 5 requests per 30 seconds. For services with many ports, scans will slow significantly. Set `NVD_API_KEY` in `.env` for 50 requests/30 seconds.

**Register:** https://nvd.nist.gov/developers/request-an-api-key (free, instant)

**Network timeout:** CVE lookups require outbound HTTPS to `nvd.nist.gov`, `cve.circl.lu`, and `api.github.com`. Confirm these are reachable from the host.

---

## WHOIS/RDAP returns "403 Forbidden" or error

Some RDAP registries reject requests without a recognized User-Agent. `whois_lookup.py` already sets a custom UA and falls back to registry-specific endpoints (Verisign, PIR). If a TLD's registry still refuses, the lookup gracefully reports the error without fabricating data.

---

## Excel export returns 500

**Symptom:** `export xlsx → 500` in evidence output  
**Root cause:** `openpyxl` version mismatch — the original source imported `ProtectedCell` and `DEFAULT_FONT` which were removed in openpyxl 3.x.  
**Fix:** Already applied in Phase 8 — `scanner/reporters/excel_exporter.py` import cleaned. If you are seeing 500 on a fresh install, verify `openpyxl==3.1.5` is installed (`venv\Scripts\pip.exe show openpyxl`).

---

## Orchestrator injection/XSS phases show 0 findings

**Symptom:** Server logs say `Injection testing failed: 'ScopeEnforcer' object has no attribute 'is_url_in_scope'`  
**Root cause (historical):** The scope enforcer only had an async `is_in_scope` method; the orchestrator needed a synchronous `is_url_in_scope`.  
**Fix:** Applied in Phase 8 — `scanner/web/scope_enforcer.py` now exposes `is_url_in_scope()`. If you see this error on a fresh install, verify you are running code from after Phase 8.

---

## Tests fail with database permission errors (Windows)

Symptom:
```
PermissionError: [WinError 32] The process cannot access the file because it is being used by another process
```

This is a pre-existing Windows file-lock issue in the original `test_database.py` teardown — the temp SQLite file cannot be unlinked while another thread still holds a connection. The Phase 8 test suite uses `database.set_db_path()` for clean isolation and does not have this issue.

---

## Vite dev server CORS errors

Ensure `CORS_ORIGINS` in `.env` includes `http://localhost:5173`. The default value already does.

---

## "Cannot find module 'tempo-routes'" in the original AI-VAPT-main

This is a Tempo devtools dependency present in the original reference codebase. The merged frontend does not use tempo-devtools and this error does not appear in the merged project.

---

## Finding the scan log for a specific scan

Each scan's SSE event log is held in memory in `ACTIVE_SCANS` for 2 hours after completion and then garbage-collected. For long-term records, retrieve the full results from the persisted project:
```
GET /api/projects/{project_id}
```
The `scans[]` array holds every scan's config, results, and timestamp.
