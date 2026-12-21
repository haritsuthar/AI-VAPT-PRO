# 🛡️ AI-VAPT PRO

### AI-Powered Vulnerability Assessment & Penetration Testing Platform

\<p align="center">
&#x20; \<img src="assets/ai-vapt-pro-logo.svg" alt="AI-VAPT PRO Logo" width="180"/>
\</p>

\<p align="center">
&#x20; \<strong>Discover. Analyze. Secure.\</strong>
\</p>

\<p align="center">
&#x20; An intelligent security assessment platform combining automated reconnaissance, vulnerability scanning, CVE intelligence, and AI-assisted security analysis.
\</p>

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" alt="Python"/>
&#x20; \<img src="[https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge\&logo=fastapi\&logoColor=white)" alt="FastAPI"/>
&#x20; \<img src="[https://img.shields.io/badge/React-Frontend-61DAFB?style=for-the-badge&logo=react&logoColor=black](https://img.shields.io/badge/React-Frontend-61DAFB?style=for-the-badge\&logo=react\&logoColor=black)" alt="React"/>
&#x20; \<img src="[https://img.shields.io/badge/TypeScript-Frontend-3178C6?style=for-the-badge&logo=typescript&logoColor=white](https://img.shields.io/badge/TypeScript-Frontend-3178C6?style=for-the-badge\&logo=typescript\&logoColor=white)" alt="TypeScript"/>
\</p>

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/VAPT-Automation-00BFFF?style=flat-square](https://img.shields.io/badge/VAPT-Automation-00BFFF?style=flat-square)" alt="VAPT"/>
&#x20; \<img src="[https://img.shields.io/badge/CVE-Intelligence-FF6B6B?style=flat-square](https://img.shields.io/badge/CVE-Intelligence-FF6B6B?style=flat-square)" alt="CVE Intelligence"/>
&#x20; \<img src="[https://img.shields.io/badge/AI-Security%20Analysis-8A63D2?style=flat-square](https://img.shields.io/badge/AI-Security%20Analysis-8A63D2?style=flat-square)" alt="AI Analysis"/>
&#x20; \<img src="[https://img.shields.io/badge/Reports-Multi--Format-20A464?style=flat-square](https://img.shields.io/badge/Reports-Multi--Format-20A464?style=flat-square)" alt="Reports"/>
\</p>

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Key Features](#-key-features)
- [Technology Stack](#-technology-stack)
- [System Architecture](#-system-architecture)
- [Scanning Capabilities](#-scanning-capabilities)
- [Project Structure](#-project-structure)
- [Installation & Setup](#-installation--setup)
- [Application URLs](#-application-urls)
- [Authorization & Security](#-authorization--security)
- [Reporting System](#-reporting-system)
- [Configuration](#-configuration)
- [Testing](#-testing)
- [Responsible Usage](#-responsible-usage)

---

## 🚀 Overview

**AI-VAPT PRO** is a professional Vulnerability Assessment and Penetration Testing (VAPT) platform designed to automate security assessment workflows and simplify vulnerability identification, analysis, and reporting.

The platform combines a modern React and TypeScript frontend with a Python and FastAPI backend, integrating real security scanning capabilities, vulnerability intelligence sources, and an AI-assisted analysis engine.

It provides a centralized environment for performing reconnaissance, identifying exposed services, detecting web application vulnerabilities, correlating CVEs, prioritizing security findings, and generating comprehensive security reports.

### 🎯 Project Objectives

- Automate essential vulnerability assessment workflows.
- Identify potential security weaknesses in authorized targets.
- Integrate reconnaissance and network scanning capabilities.
- Detect common web application security vulnerabilities.
- Correlate findings with publicly available CVE intelligence.
- Provide AI-assisted vulnerability explanations and prioritization.
- Generate professional technical and executive security reports.
- Maintain scan history and assessment data.

---

## ✨ Key Features

| Feature                       | Description                                                         |
| ----------------------------- | ------------------------------------------------------------------- |
| 🔍 Automated Reconnaissance   | Subdomain enumeration, DNS discovery and WHOIS/RDAP lookup.         |
| 🌐 Network Scanning           | Port discovery, service detection and optional Nmap integration.    |
| 🛡️ Web Vulnerability Testing | Automated testing across 13 web security modules.                   |
| 🧠 AI Security Analysis       | Rule-based vulnerability analysis and prioritization.               |
| 📡 CVE Intelligence           | Integration with NVD, CIRCL, GitHub Advisories and SearchSploit.    |
| ⚙️ Technology Fingerprinting  | Identifies technologies through HTTP response analysis.             |
| 📊 Security Dashboard         | Centralized scan and vulnerability information.                     |
| 📄 Report Generation          | Export findings in multiple professional formats.                   |
| 🔐 Authorization Control      | Deny-by-default protection for active scans against public targets. |
| 💾 Scan Persistence           | SQLite-based storage for projects, scans and assessment history.    |

---

## 🧰 Technology Stack

### Frontend

- React
- TypeScript
- Vite
- shadcn/ui
- Typed API integration
- Server-Sent Events (SSE)

### Backend

- Python 3.11+
- FastAPI
- Uvicorn
- SQLite
- Pydantic
- Python asyncio

### Security & Scanning Tools

- Nmap
- Python-Nmap
- DNS Enumeration
- WHOIS / RDAP
- NVD API
- CIRCL CVE Database
- GitHub Security Advisories
- SearchSploit

### AI & Intelligence

- Rule-based AI analysis engine
- Vulnerability prioritization
- CVE correlation
- Security finding explanations
- Executive security summaries
- Optional remote LLM integration

---

## 🏗️ System Architecture

AI-VAPT PRO follows a modular frontend-backend architecture.

```text
                 AI-VAPT PRO
                      |
          +-----------+-----------+
          |                       |
      FRONTEND                 BACKEND
          |                       |
    React + TypeScript        FastAPI
          |                       |
    Dashboard UI          API Endpoints
    Scan Interface              |
    Project Management          |
    Results & Reports           |
          |                     |
          +------ REST API -----+
                      |
              SCANNING ENGINE
                      |
       +--------------+--------------+
       |              |              |
   Reconnaissance  Port Scanner   Web Scanner
       |              |              |
       +--------------+--------------+
                      |
              CVE INTELLIGENCE
                      |
                AI ANALYSIS
                      |
             REPORT GENERATION
                      |
          JSON | PDF | XLSX | SARIF
```

---

## 🔍 Scanning Capabilities

### 1. Reconnaissance

- Subdomain enumeration.
- Passive discovery through crt.sh and HackerTarget.
- DNS brute-force enumeration.
- CDN detection.
- WHOIS/RDAP registration lookup.

### 2. Network Port Scanning

- Nmap integration.
- TCP SYN and Connect scanning.
- UDP scanning.
- Service and version detection.
- OS fingerprinting.
- NSE-based scanning.
- Built-in Python asyncio TCP connect scanner as an Nmap fallback.

### 3. Technology Fingerprinting

- HTTP response analysis.
- Server header identification.
- X-Powered-By detection.
- Cookie analysis.
- Technology marker detection.

### 4. Web Vulnerability Assessment

The platform includes a 13-module web vulnerability testing orchestrator covering:

1. SQL Injection (SQLi)
2. Cross-Site Scripting (XSS)
3. Cross-Site Request Forgery (CSRF) / Server-Side Request Forgery (SSRF)
4. Insecure Direct Object References (IDOR)
5. Authentication weaknesses
6. File upload vulnerabilities
7. Path traversal
8. Security misconfiguration
9. Sensitive data exposure
10. Business logic weaknesses
11. Rate limiting issues
12. XML External Entity (XXE)
13. Cloud security checks

### 5. CVE Intelligence

Integrated vulnerability intelligence sources:

- National Vulnerability Database (NVD 2.0)
- CIRCL Vulnerability Lookup
- GitHub Security Advisories
- SearchSploit

Features include CVE normalization, finding correlation, CVSS information and vulnerability provenance.

### 6. AI-Assisted Security Analysis

The built-in rule-based analysis engine provides:

- Vulnerability prioritization.
- Per-finding security explanations.
- CVE explanations.
- Executive summaries.
- Security report outlines.
- Optional remote LLM integration.

**Note:** The local analysis engine operates without requiring an external AI API.

---

## 📂 Project Structure

```text
AI-VAPT-MERGED/
│
├── backend/
│   ├── server/
│   │   ├── routes/
│   │   ├── middleware/
│   │   └── services/
│   │
│   ├── scanner/
│   │   ├── recon.py
│   │   ├── port_scanner.py
│   │   ├── fallback_port_scanner.py
│   │   ├── cve_scanner.py
│   │   ├── cve_intel.py
│   │   ├── ai_analysis.py
│   │   ├── authorization.py
│   │   ├── whois_lookup.py
│   │   ├── tech_fingerprint.py
│   │   ├── web/
│   │   └── reporters/
│   │
│   ├── database.py
│   ├── tests/
│   ├── run.py
│   ├── requirements.txt
│   └── .env.example
│
├── frontend/
│   ├── src/
│   │   ├── services/
│   │   ├── hooks/
│   │   ├── types/
│   │   ├── components/
│   │   └── pages/
│   │
│   ├── dist/
│   └── package.json
│
├── AI-VAPT-main/
│   └── Original reference project
│
├── vapt-toolkit-master/
│   └── Original reference project
│
├── assets/
│   └── ai-vapt-pro-logo.svg
│
└── README.md
```

---

## ⚡ Installation & Setup

### Prerequisites

| Requirement      | Version                 |
| ---------------- | ----------------------- |
| Python           | 3.11+                   |
| Node.js          | 18+                     |
| npm              | 9+                      |
| Operating System | Windows / Linux / macOS |
| Nmap             | Optional                |

### 1. Clone the Repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd AI-VAPT-MERGED
```

### 2. Backend Setup

**Windows PowerShell**

```powershell
cd backend

python -m venv venv

venv\Scripts\pip.exe install -r requirements.txt

copy .env.example .env

venv\Scripts\python.exe run.py
```

**Linux / macOS**

```bash
cd backend

python3 -m venv venv

venv/bin/pip install -r requirements.txt

cp .env.example .env

venv/bin/python run.py
```

Configure your environment variables in the `.env` file before running the application.

### 3. Frontend Setup

Open a new terminal:

```bash
cd frontend

npm install

npm run dev
```

The Vite development server will start at:

```text
http://localhost:5173
```

The development server proxies API requests to the backend on port 8000.

### 4. Production Access

The FastAPI backend serves the production frontend from `frontend/dist`.

```text
http://localhost:8000
```

---

## 🌐 Application URLs

| URL                                | Purpose                       |
| ---------------------------------- | ----------------------------- |
| `http://localhost:8000`            | Production application        |
| `http://localhost:5173`            | Frontend development server   |
| `http://localhost:8000/api/health` | Backend health check          |
| `http://localhost:8000/docs`       | Interactive API documentation |

---

## 🔐 Authorization & Security

AI-VAPT PRO implements a **deny-by-default authorization model** for active scanning against public targets.

Active scanning requires an authorized scope.

Authorization can be configured through:

**Option 1: Scan Request Scope**

Provide an authorized domain, IP address or CIDR range through the scan request's `scope` list.

**Option 2: Environment Configuration**

```env
AUTHORIZED_SCOPE=your-target.com,192.168.0.0/16
```

**Option 3: Lab Environment**

```env
AUTHORIZED_SCOPE=*
```

Setting `*` disables the public-target authorization gate and should only be used in controlled lab environments.

**Additional Security Rules:**

- Loopback addresses (`127.x`) are allowed.
- RFC1918 private network ranges are allowed.
- Passive reconnaissance scans are not subject to the active scanning gate.
- Public targets require explicit authorization.

> ⚠️ **Important:** Only scan systems, networks and applications that you own or have explicit permission to assess. Unauthorized security testing may violate applicable laws and regulations.

---

## 📊 Reporting System

AI-VAPT PRO supports multiple report formats for technical assessment and security analysis.

| Report Format  | Endpoint                                 | Description                         |
| -------------- | ---------------------------------------- | ----------------------------------- |
| JSON           | `/api/exports/scan/{id}?format=json`     | Complete scan data and AI analysis  |
| CSV            | `/api/exports/scan/{id}?format=csv`      | Structured vulnerability findings   |
| HTML           | `/api/exports/scan/{id}?format=html`     | Styled vulnerability report         |
| Markdown       | `/api/exports/scan/{id}?format=markdown` | Markdown security report            |
| Excel          | `/api/exports/scan/{id}?format=xlsx`     | Multi-sheet assessment workbook     |
| SARIF          | `/api/exports/scan/{id}?format=sarif`    | GitHub Actions security integration |
| Executive HTML | `/api/reports/executive/{id}/html`       | Executive security summary          |
| Executive PDF  | `/api/reports/executive/{id}/pdf`        | Print-ready executive report        |

---

## ⚙️ Configuration

All environment variables are configured through:

```text
backend/.env
```

Example configuration:

```env
VAPT_PORT=8000

CORS_ORIGINS=http://localhost:5173,http://localhost:3000

AUTHORIZED_SCOPE=

NVD_API_KEY=

LOG_LEVEL=INFO

# Optional remote AI integration
# AI_PROVIDER=openai
# AI_API_KEY=
# AI_BASE_URL=https://api.openai.com/v1
# AI_MODEL=gpt-4o-mini
```

### Configuration Notes

- Leave `AUTHORIZED_SCOPE` blank to deny active scans against public targets by default.
- Configure `NVD_API_KEY` to increase the available NVD API request rate.
- Remote AI integration is optional.
- The local rule-based analysis engine works without an external AI API.

Refer to `backend/.env.example` for the complete configuration template.

---

## 🧪 Testing

The backend includes a pytest test suite.

Run the tests from the backend directory:

```bash
cd backend

pytest -v
```

The project currently includes **77 pytest tests**.

---

## 🎯 Project Goals & Future Scope

AI-VAPT PRO is designed as a modular security assessment platform.

Potential future enhancements include:

- Advanced vulnerability correlation.
- Improved vulnerability prioritization.
- Additional security assessment modules.
- Enhanced dashboard analytics.
- Expanded security reporting capabilities.
- Improved assessment workflow automation.

---

## ⚖️ Responsible Usage

AI-VAPT PRO is developed for:

- Cybersecurity education and research.
- Authorized vulnerability assessments.
- Controlled penetration testing environments.
- Security auditing and defensive analysis.
- Web application security testing.

This project must only be used against systems for which appropriate authorization has been obtained.

The developer does not encourage or support unauthorized access, exploitation, or malicious activity.

---

\<p align="center">   \<strong>🛡️ AI-VAPT PRO\</strong> \</p>

\<p align="center">   \<i>Discover. Analyze. Secure.\</i> \</p>

\<p align="center">   Built for cybersecurity research, security assessment and intelligent vulnerability analysis. \</p>
