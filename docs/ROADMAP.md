# Future Development Roadmap

This document records planned improvements in priority order. Items are classified by effort and impact.

---

## High Priority (address before any public deployment)

### User authentication and session management
Add session-based login (JWT or Supabase Auth) with role-based access: Viewer (read-only results), Analyst (run scans, generate reports), Admin (manage API keys, schedules, settings). The Supabase JS client is already in the AI-VAPT-main dependency set.

### CORS and origin hardening
Remove localhost from default `CORS_ORIGINS` for production builds. Provide a production-specific `.env.production` template.

### Rate limiting on scan endpoints
Apply per-IP or per-API-key rate limiting to `POST /api/scan` to prevent abuse.

### SQLite → PostgreSQL migration
For multi-user environments. The `database.py` layer is well-abstracted; the main work is replacing the connection factory and query syntax.

---

## Medium Priority (quality improvements)

### CVE version-aware CPE matching
Replace keyword-based NVD lookups with CPE-based queries using version strings extracted from port scan service detection. This would reduce CVE false positives significantly.

### Normalizer alias table extension
The finding normalizer's `CANONICAL_TYPE` dict does not yet cover all sub-type names emitted by the injection and XSS tester internals (e.g. `"SQL Injection (Error-Based)"`, `"XSS"`). Extending the alias map would make dashboard type counts more accurate.

### SARIF `datetime.utcnow()` → `datetime.now(timezone.utc)`
One-line fix to future-proof against Python 3.14 removal.

### Browser automation test suite
Playwright or Cypress end-to-end tests verifying that scan results render correctly in the browser.

### Confidence calibration
The fallback port scanner assigns `conf: 3` (nmap-low equivalent); the connection-evidence certainty is actually higher for open ports. Normalize confidence scales between engines.

---

## Lower Priority (feature additions)

### WHOIS for IP addresses (ARIN/RIPE/APNIC RDAP)
Extend `whois_lookup.py` to query IP-address RDAP registries.

### CVE trend analysis in executive reports
Wire the `historical_scans` parameter of `ExecutiveReporter` to the full scan history from the database, rendering a risk-score trend chart.

### Scan comparison UI
The backend's `/api/reports/compare` endpoint and `ScanComparator` are fully implemented. A `ScanComparison.tsx` frontend component exists in the vapt-toolkit reference frontend — port it to the merged frontend.

### Risk heatmap UI
`HeatMapGenerator` and `RiskHeatMap.jsx` (reference) exist. Wire `/api/reports/heatmap/*` to a frontend heat map component.

### Webhook delivery retry dashboard
`webhook_logs` table is populated but no frontend shows delivery history or retry status.

### Scan scheduling UI
`ScheduleManager.jsx` exists in the reference frontend. Port to the merged frontend and wire to `/api/admin/schedules`.

### Notification settings UI
`NotificationCenter.jsx` and `NotificationSettings.jsx` exist in the reference frontend. Port to the merged frontend.

### Template builder UI
`TemplateBuilder/` and `ReportTemplateManager/` exist in the reference frontend. Port to the merged frontend.

### Docker image hardening
Add non-root user, read-only filesystem mounts, and health-check configuration to `Dockerfile`.

### Python 3.13 / React 19 upgrade path
Pin compatibility tested: Python 3.13 (current), React 18 (current). Upgrade to React 19 requires re-testing Radix UI components. Upgrade notes should be tracked in a separate compatibility document.
