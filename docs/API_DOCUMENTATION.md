# API Documentation

Base URL: `http://localhost:8000`

Interactive docs (Swagger UI): `http://localhost:8000/docs`

All endpoints prefixed `/api`. Authentication is optional Bearer token (API keys managed via `/api/admin/api-keys`).

---

## Health

### GET /api/health
Returns server status, database connectivity, and tool availability.

**Response 200**
```json
{
  "status": "ok",
  "timestamp": "2026-12-19T07:00:00+00:00",
  "python_version": "3.13.17",
  "platform": "Windows",
  "database": { "ok": true, "error": null },
  "tools": {
    "nmap": { "available": false, "path": null },
    "searchsploit": { "available": false, "path": null }
  }
}
```

---

## Scans

### POST /api/scan/validate
Validate a scan configuration before starting. Returns authorization verdict and warnings.

**Request body** (all optional fields shown)
```json
{
  "target": "127.0.0.1",
  "scan_classification": "active",
  "recon": true,
  "ports": true,
  "cve": true,
  "web": false,
  "web_vulnerability_scan": true,
  "web_depth": 2,
  "port_range": "top-100",
  "scan_type": "connect",
  "version_detect": true,
  "scope": ["127.0.0.1"],
  "web_test_injection": true,
  "web_test_xss": true,
  "web_test_xxe": true
}
```

**Response 200**
```json
{
  "valid": true,
  "authorization": {
    "authorized": true,
    "reason": "Local/lab address — allowed for lab scanning."
  },
  "warnings": [
    { "level": "warning", "message": "nmap not found — built-in connect scanner will be used." }
  ]
}
```

---

### POST /api/scan
Start a scan. Returns immediately with a `scan_id`; stream events via SSE.

**Request body**: same schema as `/api/scan/validate` plus `project_name` (optional string).

**Response 200**: `{ "scan_id": "uuid" }`

---

### GET /api/scan/{scan_id}/stream
Server-Sent Events stream. Each frame: `data: {JSON}\n\n`

**Event types**

| event | Payload fields | Notes |
|-------|---------------|-------|
| `start` | `target`, `scan_type` | Scan started |
| `module_start` | `module` | Module beginning |
| `progress` | `message` | Log line |
| `recon` | `data: ReconResult` | Subdomain + DNS + WHOIS |
| `ports` | `data: PortResult` | Open ports |
| `tech` | `data: TechResult` | Technology fingerprint |
| `cve` | `data: CveResult` | CVE records |
| `web` | `data: WebResult` | Simple web scanner |
| `web_vulnerabilities` | `data: WebResult` | Orchestrator suite |
| `ai_analysis` | `data: AiPayload` | Rule-based analysis |
| `module_error` | `module`, `message` | Non-fatal module failure |
| `done` | `project_id`, `project_name` | Scan persisted |
| `error` | `message` | Fatal scan error |
| `stopped` | `message` | Scan cancelled |

---

### GET /api/scan/{scan_id}/status
Poll scan status without opening an SSE stream.

**Response**: `{ scan_id, status, target, events_count, project_id }`

---

### DELETE /api/scan/{scan_id}
Stop a running scan. Returns `{ "ok": true }`.

---

## Projects

### GET /api/projects
List all persisted projects with latest scan summaries.

### GET /api/dashboard
Aggregated statistics: totals, CVE severity distribution, module usage, recent projects.

### GET /api/projects/{id}
Full project detail including complete scan history array and latest results.

### PATCH /api/projects/{id}
Rename a project. Body: `{ "name": "New Name" }`

### DELETE /api/projects/{id}
Delete a project and all its scan history.

---

## Reports and Exports

### GET /api/exports/scan/{id}
Export scan results.

**Query parameters**
- `format` — `json` | `csv` | `html` | `markdown` | `xlsx` | `sarif`
- `include_metadata` — `true` | `false` (default true)
- `include_evidence` — `true` | `false` (default true)
- `severity` — filter: `critical` | `high` | `medium` | `low`

### GET /api/reports/executive/{id}
Executive summary JSON data (risk score, metrics, top findings, remediation roadmap).

### GET /api/reports/executive/{id}/html
Executive summary as a print-ready single-page HTML report.

### GET /api/reports/executive/{id}/pdf
Executive summary as a PDF (ReportLab). Returns `application/pdf`.

### GET /api/reports/heatmap/by-target
Risk heatmap data grouped by target.

### GET /api/reports/heatmap/by-time
Risk trend over time.

### POST /api/reports/compare
Compare two scans. Body: `{ "scan_id_1": "...", "scan_id_2": "..." }`

---

## Findings

### GET /api/findings/{finding_id}/hints
Manual verification hints for a specific finding type.

---

## Admin

### GET/POST/DELETE /api/admin/api-keys
Manage API keys for programmatic access.

### GET/POST/PATCH/DELETE /api/admin/schedules
Recurring scan schedules (daily / weekly / monthly via APScheduler).

### GET/POST/PATCH /api/admin/fp-patterns
False positive suppression patterns.

### GET /api/system/tools
Current tool availability (nmap, searchsploit, WSL).

---

## Bulk Scanning

### POST /api/bulk/scan
Submit a bulk scan job for up to 100 targets.

### GET /api/bulk/{job_id}
Job status and per-target results.

---

## Webhooks and Notifications

### GET/POST/DELETE /api/webhooks
CRUD webhook endpoints. Webhooks are HMAC-signed.

### GET/POST /api/notifications/config
Notification channel settings (email, Slack, Teams).

---

## Finding Schema (standardized, all formats)

```json
{
  "finding_id": "WEB-20261219120000-a1b2c3d4",
  "name": "SQL Injection",
  "severity": "High",
  "status": "confirmed",
  "description": "...",
  "endpoint": "http://target/login",
  "parameter": "username",
  "payload": "' OR 1=1--",
  "evidence": "SQL error in response: ...",
  "cwe_id": "CWE-89",
  "cve_ids": [],
  "cvss": { "score": null, "source": "none" },
  "owasp_category": "A03:2021 - Injection",
  "remediation": ["Use parameterized queries", "..."],
  "confidence": { "score": 90, "level": "High" },
  "cve_linkage": []
}
```
