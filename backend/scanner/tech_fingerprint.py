"""
Technology fingerprinting from real HTTP responses.

Sends a single GET to the target URL and derives detected technologies
from evidence actually present in the response:
  - Server / X-Powered-By / X-AspNet-Version / X-AspNetMvc-Version /
    X-Generator / Via headers
  - Set-Cookie markers (PHPSESSID, JSESSIONID, ASP.NET_SessionId,
    laravel_session, csrftoken+sessionid)
  - Body markers (meta generator tag, wp-content paths, /cdn-cgi/,
    jQuery version string)

Each detection carries the exact evidence string it was derived from and a
confidence level. No detection is emitted without a matching marker.
"""

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional

import aiohttp

logger = logging.getLogger(__name__)

_HEADER_RULES = [
    # (header, technology, confidence)
    ("Server",          None,           "high"),   # value inspected separately
    ("X-Powered-By",    None,           "high"),
    ("X-AspNet-Version", "ASP.NET",     "high"),
    ("X-AspNetMvc-Version", "ASP.NET MVC", "high"),
    ("X-Generator",     None,           "medium"),
    ("Via",             None,           "medium"),
]

_COOKIE_MARKERS = {
    "phpsessid":          ("PHP", "high"),
    "jsessionid":         ("Java", "high"),
    "asp.net_sessionid":  ("ASP.NET", "high"),
    "laravel_session":    ("Laravel (PHP)", "high"),
    "csrftoken":          ("Django (possible)", "low"),
    "sessionid":          ("Django (possible)", "low"),
}

_BODY_MARKERS = [
    (re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I),
     None, "high"),
    (re.compile(r'wp-content|wp-includes', re.I), "WordPress", "high"),
    (re.compile(r'/cdn-cgi/', re.I), "Cloudflare", "high"),
    (re.compile(r'jquery[.\-]?(\d+\.\d+(?:\.\d+)?)', re.I), "jQuery", "medium"),
]

# Well-known Server/X-Powered-By value normalisation
_SERVER_HINTS = {
    "uvicorn":   "Python / Uvicorn (ASGI)",
    "gunicorn":  "Python / Gunicorn (WSGI)",
    "wsgiserver":"Python / CherryPy",
    "nginx":     "Nginx",
    "apache":    "Apache HTTP Server",
    "microsoft-iis": "Microsoft IIS",
    "express":   "Node.js / Express",
    "php":       "PHP",
    "tomcat":    "Apache Tomcat",
    "jetty":     "Jetty (Java)",
    "openresty": "OpenResty",
    "caddy":     "Caddy",
    "lighttpd":  "lighttpd",
    "simplehttp": "Python http.server",
    "basehttp":  "Python http.server",
}


class TechFingerprint:
    """Fingerprint the technology stack behind an HTTP(S) endpoint."""

    def __init__(self, url: str, timeout: int = 10):
        if not url.startswith(("http://", "https://")):
            url = f"http://{url}"
        self.url = url
        self.timeout = aiohttp.ClientTimeout(total=timeout)

    async def run(self) -> Dict[str, Any]:
        """Return {'url', 'reachable', 'technologies': [...]} from one real request."""
        result: Dict[str, Any] = {
            "url": self.url,
            "reachable": False,
            "technologies": [],
        }
        try:
            async with aiohttp.ClientSession(timeout=self.timeout) as session:
                async with session.get(self.url, allow_redirects=True) as resp:
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    body = await resp.text(errors="ignore")
                    result["http_status"] = resp.status
        except asyncio.TimeoutError:
            result["error"] = "Request timed out."
            return result
        except Exception as exc:
            result["error"] = f"Request failed: {exc}"
            return result

        result["reachable"] = True
        found: List[Dict[str, str]] = []

        def add(name: str, evidence: str, confidence: str):
            entry = {"name": name, "evidence": evidence, "confidence": confidence}
            if entry not in found:
                found.append(entry)

        # Header-derived
        server_val = headers.get("server")
        if server_val:
            hint = next((label for key, label in _SERVER_HINTS.items()
                         if key in server_val.lower()), None)
            add(hint or f"Server: {server_val}",
                f"Server header: '{server_val}'", "high")

        for header, tech, conf in _HEADER_RULES:
            val = headers.get(header.lower().replace("-", "-"))
            if not val or header == "Server":
                continue
            add(tech or f"{header}: {val}", f"{header} header: '{val}'", conf)

        # Cookie-derived
        cookie_blob = headers.get("set-cookie", "")
        for marker, (tech, conf) in _COOKIE_MARKERS.items():
            if marker in cookie_blob.lower():
                add(tech, f"Set-Cookie marker: '{marker}'", conf)

        # Body-derived
        for pattern, tech, conf in _BODY_MARKERS:
            m = pattern.search(body)
            if not m:
                continue
            evidence = f"Response body marker: '{m.group(0)[:80]}'"
            name = tech
            if name is None and m.groups():
                name = m.group(1)[:60]
            elif name is None:
                name = "Generator meta tag"
            add(name, evidence, conf)

        result["technologies"] = found
        return result


async def fingerprint(url: str) -> Dict[str, Any]:
    """Convenience wrapper."""
    return await TechFingerprint(url).run()
