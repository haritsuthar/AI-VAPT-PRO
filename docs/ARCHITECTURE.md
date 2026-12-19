# Architecture Documentation

## Overview

AI-VAPT PRO is a two-process web application. The FastAPI backend exposes a REST + SSE API and in production also serves the React frontend as static files from its own process.

```
Browser ──────────────────────────────────────────────────────
  React / TypeScript SPA
  ├── services/api.ts          Typed fetch wrapper
  ├── services/scanService.ts  Scan lifecycle + SSE parser
  ├── hooks/useScanRun.ts      Scan state machine
  └── pages/                   Dashboard, Scan, Projects, Detail
                              │
           HTTP/SSE (same origin, or :5173→:8000 proxy in dev)
                              │
FastAPI backend (:8000) ──────┼───────────────────────────────
  server/main.py               App factory, CORS, static mount
  server/routes/
  ├── scan.py                  POST /api/scan (SSE stream)
  ├── projects.py              CRUD /api/projects
  ├── reports.py               /api/exports, /api/reports
  ├── bulk.py                  Bulk job queue
  ├── webhooks.py              Webhook CRUD
  ├── notifications.py         Notification config
  ├── admin.py                 API keys, schedules, FP patterns
  └── health.py                GET /api/health
  server/services/scan_service.py   Module orchestration
                              │
  Scanner modules ────────────┼───────────────────────────────
  scanner/
  ├── authorization.py         Deny-by-default active scan gate
  ├── recon.py                 Subdomain enum + DNS + CDN + WHOIS
  ├── port_scanner.py          nmap (python-nmap / WSL)
  ├── fallback_port_scanner.py Python asyncio connect (no nmap)
  ├── tech_fingerprint.py      HTTP response technology detection
  ├── cve_scanner.py           NVD / CIRCL / GitHub / SearchSploit
  ├── cve_intel.py             Record normalization + finding linkage
  ├── ai_analysis.py           Rule-based analysis + optional LLM
  ├── web_scanner.py           Simple web scanner (depth 1-3)
  └── web/
      ├── web_scanner_orchestrator.py   13-phase pipeline
      ├── surface_mapper.py             Crawler + endpoint discovery
      ├── injection_tester.py           SQLi / Command / NoSQL / LDAP
      ├── xss_tester.py                 Reflected / Stored / DOM XSS
      ├── xxe_tester.py                 XXE (error + reflection)
      ├── auth_tester.py                Authentication weaknesses
      ├── access_control_tester.py      IDOR / privilege escalation
      ├── csrf_ssrf_tester.py           CSRF + SSRF
      ├── file_misconfig_tester.py      File upload + path traversal
      ├── sensitive_data_tester.py      PII / secrets exposure
      ├── business_logic_tester.py      Logic flaws
      ├── ratelimit_tester.py           Rate limiting
      ├── cloud_scanner.py              AWS/GCP/Azure metadata
      ├── js_analyzer.py                JS file secret + endpoint detection
      ├── finding_normalizer.py         Standardized finding schema
      ├── vulnerability_classifier.py   OWASP / CWE / CVSS
      ├── confidence_scorer.py          Per-finding confidence
      ├── fp_pattern_database.py        False positive suppression
      ├── scope_enforcer.py             URL-level scope enforcement
      └── evidence_collector.py         Deduplication + aggregation
  scanner/reporters/
  ├── export_generator.py      JSON / CSV / HTML / SARIF / Markdown / XLSX
  ├── executive_reporter.py    C-level HTML executive summary
  ├── pdf_executive.py         ReportLab PDF
  ├── excel_exporter.py        openpyxl multi-sheet workbook
  ├── sarif_reporter.py        SARIF v2.1.0 (GitHub Actions)
  ├── heatmap_generator.py     Risk heatmap data
  └── template_engine.py       Jinja2 custom report templates
                              │
  SQLite (vapt.db) ───────────┼───────────────────────────────
  Tables: projects · bulk_jobs · scheduled_jobs · fp_patterns
          api_keys · schedules · webhooks · webhook_logs
          bulk_job_targets · report_templates · template_variables
```

## Scan Lifecycle

```
Frontend                 Backend
  │                        │
  ├─POST /api/scan/validate─►  authorization gate + nmap check
  │◄── {valid, warnings} ──┤
  │                        │
  ├─POST /api/scan ─────────►  create ScanState, asyncio.create_task()
  │◄── {scan_id} ───────────┤
  │                        │
  ├─GET /api/scan/{id}/stream  SSE: open persistent connection
  │◄── data: {event: "start"} ──────────────────────────────┐
  │◄── data: {event: "module_start", module: "recon"}       │
  │◄── data: {event: "progress", message: "..."}            │ async
  │◄── data: {event: "recon", data: {...}}                  │ task
  │◄── data: {event: "ports", data: {...}}                  │
  │◄── data: {event: "tech", data: {...}}                   │
  │◄── data: {event: "cve",  data: {...}}                   │
  │◄── data: {event: "web_vulnerabilities", data: {...}}    │
  │◄── data: {event: "ai_analysis", data: {...}}            │
  │◄── data: {event: "done", project_id: "..."}  ──────────┘
  │                        │  save_project() → vapt.db
  │                        │
  ├─GET /api/projects/{pid}─►  retrieve persisted full results
  │◄── ProjectDetail ───────┤
```

## Standardized Finding Schema

Every web vulnerability finding produced by any scanner engine passes through `scanner/web/finding_normalizer.py` before storage or API emission:

```
{
  finding_id      WEB-{timestamp}-{hash8}
  name            canonical type (OWASP vocabulary)
  severity        Critical | High | Medium | Low | Info
  status          confirmed | suspected
  description     scanner evidence (never AI-generated)
  endpoint        affected URL
  parameter       affected parameter name
  evidence        raw scanner observation (response text, header, etc.)
  cwe_id          CWE-{n} (classifier-mapped; empty when not applicable)
  cve_ids         [ ] (populated only by CVE correlation)
  cvss            { score: null | float, source: "none" | "estimated-from-severity" | "cve-correlated" }
  owasp_category  A0n:2021 - ...
  remediation     [ ] actionable steps (classifier-sourced)
  confidence      { score: 0-100, level: High | Medium | Low }
  cve_linkage     [ { cve_id, reason } ] (token-overlap links; always advisory)
}
```

CVSS is never fabricated: `source` is always set to explain where the number came from, or `"none"` when absent.

## Data Flow: AI Analysis

```
web findings + CVE records
        │
   scanner/cve_intel.py        correlate_findings()
        │  token-overlap match
        ▼
   findings enriched with cve_ids / cvss(source=cve-correlated)
        │
   scanner/ai_analysis.py      AiAnalysisEngine.generate()
        │  deterministic templates over real scanner output
        ▼
   {
     generated_by: "rule-based-analysis-engine"
     model_claim:  "none — no trained model claimed"
     disclaimer:   "AI-generated text; distinct from scanner evidence"
     executive_summary, prioritized_findings, cve_explanations,
     report_outline, remote: { used: false }
   }
```

No CVE identifier, CVSS number, severity, or CWE is generated by the AI layer — those come exclusively from the scanner and CVE intelligence layers.
