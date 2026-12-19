# AI-VAPT PRO
## AI-Powered Vulnerability Assessment and Penetration Testing Platform

A professional cybersecurity assessment platform that combines a React/TypeScript frontend with a Python/FastAPI backend, real scanning modules (nmap, web vulnerability testing, CVE intelligence), and a rule-based AI analysis layer.

---

## Quick Start

### Prerequisites
- Python 3.11+ (Python 3.13 tested)
- Node.js 18+ and npm 9+
- Windows, Linux, or macOS
- nmap (optional — the built-in connect scanner runs automatically when nmap is absent)

### 1. Backend
```powershell
# Windows PowerShell
cd D:\PROJECTS\AI-VAPT-MERGED\backend
python -m venv venv
venv\Scripts\pip.exe install -r requirements.txt
copy .env.example .env          # then edit .env with your settings
venv\Scripts\python.exe run.py
```

```bash
# Linux / macOS
cd /path/to/AI-VAPT-MERGED/backend
python3 -m venv venv
venv/bin/pip install -r requirements.txt
cp .env.example .env            # then edit .env
venv/bin/python run.py
```

Backend listens on `http://0.0.0.0:8000` and serves the built frontend from `../frontend/dist`.

### 2. Frontend (development hot-reload)
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\frontend
npm install
npm run dev
# → http://localhost:5173  (proxies /api to :8000)
```

### 3. Access URLs
| URL | Description |
|-----|-------------|
| `http://localhost:8000` | Production — backend serves built UI |
| `http://localhost:5173` | Development — Vite dev server |
| `http://localhost:8000/api/health` | Health check |
| `http://localhost:8000/docs` | Interactive OpenAPI documentation |

---

## Project Structure

```
AI-VAPT-MERGED/
├── backend/                    Python / FastAPI backend
│   ├── server/                 FastAPI app, routes, middleware, services
│   ├── scanner/                All scanning modules
│   │   ├── recon.py            Subdomain enum (crt.sh, HackerTarget, DNS brute-force)
│   │   ├── port_scanner.py     nmap wrapper (python-nmap + WSL)
│   │   ├── fallback_port_scanner.py  Python asyncio connect scanner (nmap-absent fallback)
│   │   ├── cve_scanner.py      NVD / CIRCL / GitHub Advisory / SearchSploit
│   │   ├── cve_intel.py        CVE record normalization and finding correlation
│   │   ├── ai_analysis.py      Rule-based analysis engine (optional remote LLM)
│   │   ├── authorization.py    Deny-by-default active scan gate
│   │   ├── whois_lookup.py     RDAP/WHOIS registration lookup
│   │   ├── tech_fingerprint.py HTTP response technology fingerprinting
│   │   ├── web/                13-module web vulnerability orchestrator
│   │   └── reporters/          PDF, Excel, SARIF, HTML, executive, heatmap reports
│   ├── database.py             SQLite persistence (projects, scans, CVE, AI, history)
│   ├── tests/                  77 pytest tests
│   ├── run.py                  Uvicorn entry point
│   ├── requirements.txt        Python dependencies
│   └── .env.example            Environment variable template
│
├── frontend/                   React / TypeScript frontend
│   ├── src/
│   │   ├── services/           Typed API client (scan, project, auth, export)
│   │   ├── hooks/              useScanRun (SSE state machine)
│   │   ├── types/              Shared TypeScript models
│   │   ├── components/         shadcn/ui + scan/results/dashboard/layout
│   │   └── pages/              Dashboard, Scan, Projects, ProjectDetail
│   ├── dist/                   Production build (served by FastAPI)
│   └── package.json
│
├── AI-VAPT-main/               ORIGINAL — read-only reference (untouched)
└── vapt-toolkit-master/        ORIGINAL — read-only reference (untouched)
```

---

## Scanning Capabilities

| Module | What it does | Requires |
|--------|-------------|---------|
| Reconnaissance | Subdomain enumeration (3 passive sources + DNS brute-force), CDN detection, WHOIS/RDAP | Network |
| Port scanning | nmap SYN/Connect/UDP/Aggressive + OS/version/NSE; falls back to built-in Python TCP connect scanner | nmap optional |
| Technology fingerprint | Single HTTP GET → Server/X-Powered-By/cookie/body marker detection | Network |
| Web vulnerability suite | 13 modules: SQLi, XSS, CSRF/SSRF, IDOR, auth, file upload, path traversal, misconfiguration, sensitive data, business logic, rate limiting, XXE, cloud | Network |
| CVE intelligence | NVD 2.0, CIRCL, GitHub Advisories, SearchSploit correlation with provenance-labelled CVSS | Network |
| AI analysis | Rule-based: prioritization, per-finding explanation, CVE explainers, executive summaries, report outline | None (local) |

---

## Authorization Model

Active (intrusive) scanning is **deny-by-default for public targets**. Authorize by one of:
1. Passing a `scope` list in the scan request (domain, IP, or CIDR)
2. Setting `AUTHORIZED_SCOPE=your-target.com,192.168.0.0/16` in `.env`
3. Setting `AUTHORIZED_SCOPE=*` to disable the gate entirely (lab environments)

Loopback addresses (`127.x`) and RFC1918 private ranges are always allowed without configuration.

Passive scans (OSINT/DNS only) are never gated.

---

## Reports Available

| Format | Endpoint | Contents |
|--------|----------|---------|
| JSON | `/api/exports/scan/{id}?format=json` | Full findings + metadata + AI analysis |
| CSV | `/api/exports/scan/{id}?format=csv` | Findings table with all standardized columns |
| HTML | `/api/exports/scan/{id}?format=html` | Styled scan report |
| Markdown | `/api/exports/scan/{id}?format=markdown` | Plain text report |
| Excel | `/api/exports/scan/{id}?format=xlsx` | Multi-sheet workbook |
| SARIF | `/api/exports/scan/{id}?format=sarif` | GitHub Actions code scanning |
| Executive HTML | `/api/reports/executive/{id}/html` | C-level one-page summary |
| Executive PDF | `/api/reports/executive/{id}/pdf` | Print-ready PDF |

---

## Configuration Reference

See `backend/.env.example` for all variables. Key settings:

```env
VAPT_PORT=8000
CORS_ORIGINS=http://localhost:5173,http://localhost:3000
AUTHORIZED_SCOPE=                # leave blank → deny public; set * → allow all
NVD_API_KEY=                     # optional: 50 req/30s instead of 5 req/30s
LOG_LEVEL=INFO

# Optional remote AI (disabled by default — deterministic engine runs always)
# AI_PROVIDER=openai
# AI_API_KEY=
# AI_BASE_URL=https://api.openai.com/v1
# AI_MODEL=gpt-4o-mini
```
