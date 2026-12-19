# Configuration Guide

All runtime configuration is loaded from `backend/.env`. Copy `backend/.env.example` and edit before first run.

---

## Environment Variables

### Server

| Variable | Default | Description |
|----------|---------|-------------|
| `VAPT_PORT` | `8000` | Port the backend listens on |
| `LOG_LEVEL` | `INFO` | Python logging level (DEBUG / INFO / WARNING / ERROR) |

### CORS

| Variable | Default | Description |
|----------|---------|-------------|
| `CORS_ORIGINS` | `http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000` | Comma-separated list of allowed frontend origins |

For production, set this to your actual domain: `CORS_ORIGINS=https://vapt.yourdomain.com`

### Database

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_PATH` | _(blank — uses `backend/vapt.db`)_ | Override the SQLite file path |

### Authorization (Active Scanning Gate)

| Variable | Default | Description |
|----------|---------|-------------|
| `AUTHORIZED_SCOPE` | _(blank — deny all public targets)_ | Comma-separated domains, IPs, or CIDRs permitted for active scanning |

Examples:
```env
# Allow a specific domain and subnet
AUTHORIZED_SCOPE=lab.internal,192.168.1.0/24

# Allow everything (lab / CTF environments only)
AUTHORIZED_SCOPE=*
```

Loopback (`127.x`, `::1`) and RFC1918 private ranges are always allowed regardless of this setting. Passive-only scans are never gated.

### CVE Intelligence

| Variable | Default | Description |
|----------|---------|-------------|
| `NVD_API_KEY` | _(blank)_ | NVD API key for 50 req/30s instead of 5 req/30s. Register free at https://nvd.nist.gov/developers/request-an-api-key |

### Notifications (all optional)

| Variable | Description |
|----------|-------------|
| `SMTP_HOST` | SMTP server for email notifications |
| `SMTP_PORT` | SMTP port (default 587) |
| `SMTP_USERNAME` | SMTP login username |
| `SMTP_PASSWORD` | SMTP password / app password |
| `SMTP_FROM_EMAIL` | Sender address |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook for critical findings |
| `TEAMS_WEBHOOK_URL` | Microsoft Teams incoming webhook |

### Remote AI Provider (disabled by default)

The deterministic rule-based analysis engine runs without any configuration. To augment it with a remote LLM:

| Variable | Description |
|----------|-------------|
| `AI_PROVIDER` | Provider name (e.g. `openai`, `anthropic`) |
| `AI_API_KEY` | API key — read from env only, never logged or included in outputs |
| `AI_BASE_URL` | API base URL (e.g. `https://api.openai.com/v1`) |
| `AI_MODEL` | Model name (e.g. `gpt-4o-mini`) |

The remote LLM receives only a slim, non-sensitive payload (finding names, severities, CVE IDs). On failure it falls back silently to the deterministic engine.

### API Key Authentication

| Variable | Default | Description |
|----------|---------|-------------|
| `API_KEY_SECRET` | `change-me-before-production` | Secret used for API key hashing. Generate with: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `API_KEY_EXPIRY_DAYS` | `90` | Days before API keys expire |

---

## Vite Dev Server Proxy

When running the frontend dev server (`npm run dev`), all `/api` requests are proxied to `http://127.0.0.1:8000` by `frontend/vite.config.ts`. No additional configuration is needed for local development.

---

## Production Deployment Checklist

- [ ] Change `API_KEY_SECRET` to a strong random value
- [ ] Set `CORS_ORIGINS` to your actual frontend domain
- [ ] Set `AUTHORIZED_SCOPE` explicitly (never leave `*` in production)
- [ ] Review `LOG_LEVEL=WARNING` or `ERROR` for production
- [ ] Place the backend behind a reverse proxy (nginx, Caddy) with TLS
- [ ] Run the frontend build once: `cd frontend && npm run build`
- [ ] Configure the reverse proxy to serve `frontend/dist` as the root
