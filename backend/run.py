#!/usr/bin/env python3
"""
AI-VAPT PRO — Backend startup script.

Run from the backend/ directory:
    python run.py

Or via uvicorn directly:
    uvicorn server.main:app --host 0.0.0.0 --port 8000 --reload
"""

import os
import sys
from pathlib import Path

# Ensure the backend directory is on sys.path so all imports resolve
BACKEND_DIR = Path(__file__).parent.resolve()
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Load .env before anything else
from dotenv import load_dotenv
load_dotenv(BACKEND_DIR / ".env")

if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("VAPT_PORT", 8000))
    log_level = os.environ.get("LOG_LEVEL", "info").lower()

    print(f"[AI-VAPT PRO] Starting backend on http://0.0.0.0:{port}")
    print(f"[AI-VAPT PRO] API docs: http://localhost:{port}/docs")
    print(f"[AI-VAPT PRO] Health:   http://localhost:{port}/api/health")

    uvicorn.run(
        "server.main:app",
        host="0.0.0.0",
        port=port,
        reload=False,
        log_level=log_level,
    )
