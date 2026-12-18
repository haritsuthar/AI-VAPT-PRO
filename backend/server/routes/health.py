"""Health check endpoint — confirms the API is running and reports tool availability."""

import sys
import platform
from datetime import datetime, timezone

from fastapi import APIRouter
from fastapi.responses import JSONResponse

router = APIRouter()


@router.get("/api/health", tags=["health"])
async def health_check():
    """
    Returns 200 OK with a JSON payload summarising:
    - API status
    - Server timestamp
    - Python version
    - Database reachability
    - WSL / nmap / searchsploit availability
    """
    # Database check
    db_ok = False
    db_error = None
    try:
        from database import init_db
        init_db()
        db_ok = True
    except Exception as exc:
        db_error = str(exc)

    # Tool availability check (non-blocking — WSLConfig already ran at import time)
    try:
        from wsl_config import wsl
        tool_status = wsl.get_status()
    except Exception:
        tool_status = {"nmap": {"available": False}, "searchsploit": {"available": False}}

    payload = {
        "status": "ok",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "python_version": sys.version,
        "platform": platform.system(),
        "database": {
            "ok": db_ok,
            "error": db_error,
        },
        "tools": tool_status,
    }

    status_code = 200 if db_ok else 503
    return JSONResponse(content=payload, status_code=status_code)
