# Installation Guide

## System Requirements

| Component | Minimum | Tested |
|-----------|---------|--------|
| Python | 3.11 | 3.13.17 |
| Node.js | 18 | 26.15.0 |
| npm | 9 | 11.5.2 |
| OS | Windows 10 / Ubuntu 20.04 / macOS 12 | Windows 11 |
| RAM | 2 GB | — |
| Disk | 500 MB (excl. node_modules) | — |

nmap is **optional**. The platform uses a built-in Python asyncio TCP connect scanner as a fallback and clearly labels results when it is active.

---

## Step-by-Step Installation

### 1. Clone or download the project
The workspace is already at `D:\PROJECTS\AI-VAPT-MERGED\`. Both `AI-VAPT-main\` and `vapt-toolkit-master\` inside it are read-only reference copies — do not modify them.

### 2. Create the Python virtual environment
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\backend
python -m venv venv
```

### 3. Install Python dependencies
```powershell
venv\Scripts\pip.exe install -r requirements.txt
```

If any version pin fails (this was observed with jinja2==3.2.0 and apscheduler==3.12.1 in the original source), the `requirements.txt` already contains the corrected pinned versions:
- `jinja2==3.1.6`
- `apscheduler==3.11.0`
- `openpyxl==3.1.5`

### 4. Configure the environment
```powershell
copy .env.example .env
# Open .env in your editor and review:
#   CORS_ORIGINS        — add your frontend origin if different from default
#   AUTHORIZED_SCOPE    — list targets you are authorized to scan actively
#   NVD_API_KEY         — optional, increases NVD rate limit
```

### 5. Start the backend
```powershell
venv\Scripts\python.exe run.py
```

The backend starts on port 8000, initializes the SQLite database (`vapt.db`), and mounts the pre-built frontend from `../frontend/dist`. On first start you will see:

```
[AI-VAPT PRO] Starting backend on http://0.0.0.0:8000
[AI-VAPT PRO] API docs: http://localhost:8000/docs
[AI-VAPT PRO] Health:   http://localhost:8000/api/health
INFO:     Application startup complete.
INFO:     Uvicorn running on http://0.0.0.0:8000
```

### 6. Verify startup
```powershell
Invoke-RestMethod http://localhost:8000/api/health
```
Expected: `{ "status": "ok", "database": { "ok": true }, ... }`

### 7. Install frontend dependencies (for development only)
```powershell
cd D:\PROJECTS\AI-VAPT-MERGED\frontend
npm install
npm run dev        # hot-reload dev server at http://localhost:5173
```

The production build in `frontend/dist/` is already committed and served by the backend. You only need to run the frontend build yourself if you modify the UI:
```powershell
npm run build      # outputs to frontend/dist/
```

---

## Optional: Install nmap

Without nmap the platform uses the built-in Python TCP connect scanner, which performs connect-only scans with HTTP banner grabs. To enable the full nmap engine:

**Windows:**
```
choco install nmap
```
or download from https://nmap.org/download.html

**WSL (Windows Subsystem for Linux):**
```bash
sudo apt install nmap
```

**Linux / macOS:**
```bash
sudo apt install nmap     # Debian/Ubuntu
brew install nmap         # macOS
```

Restart the backend after installation — `wsl_config.py` auto-detects the binary on startup.

---

## Docker Deployment

A `docker-compose.yml` is provided in `backend/`:
```bash
cd backend
docker-compose up --build
```
See `docs/DOCKER_DEPLOYMENT.md` for multi-container configuration.

---

## Verifying the Installation

```powershell
# Health check
Invoke-RestMethod http://localhost:8000/api/health

# OpenAPI docs
Start-Process http://localhost:8000/docs

# Run all tests
cd D:\PROJECTS\AI-VAPT-MERGED\backend
venv\Scripts\python.exe -m pytest tests/test_phase4_modules.py tests/test_phase5_web_scan.py tests/test_phase6_intel.py tests/test_phase8_reporting_db.py -q
```

Expected output: `77 passed` (with deprecation warnings about Python 3.13 datetime.utcnow — harmless).
