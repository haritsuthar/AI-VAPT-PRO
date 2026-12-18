"""
Authorized local vulnerable web lab — an in-process HTTP server used to
validate the web scanning engines with REAL request/response behaviour.

Deliberately vulnerable behaviours (this is its purpose, like DVWA):
  * /search?q=          — reflects q verbatim (XSS); SQL error text when the
                          value contains a quote/OR (error-based SQLi signal)
  * POST /login         — reflects SQL error text when a form field carries a
                          quote (form-based SQLi signal)
  * /redirect?next=     — 302 redirects to any absolute URL (open redirect)
  * any path containing ../ — returns passwd-style content (path traversal)
  * POST /xml           — emits "XML Parsing Error: undefined entity" and
                          echoes the submitted XML body (XXE error+reflection)
  * every response lacks security headers (missing-header findings)

Only ever binds 127.0.0.1 on an ephemeral port.
"""

import asyncio
from typing import Optional, Tuple


class VulnLab:
    def __init__(self):
        self.server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.url: str = ""

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> "VulnLab":
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        return self

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    @property
    def netloc(self) -> str:
        return f"127.0.0.1:{self.port}"

    # ── HTTP plumbing ────────────────────────────────────────────────────────

    @staticmethod
    def _parse_request(data: bytes) -> Tuple[str, str, bytes]:
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1", "ignore").split("\r\n")
        method, path = "GET", "/"
        if lines:
            parts = lines[0].split(" ")
            if len(parts) >= 2:
                method, path = parts[0], parts[1]
        return method.upper(), path, body

    async def _handle(self, reader, writer):
        import os as _os
        debug = bool(_os.environ.get("LAB_DEBUG"))
        try:
            data = await asyncio.wait_for(reader.read(65536), timeout=5)
            while b"\r\n\r\n" not in data:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=3)
                if not chunk:
                    break
                data += chunk
            try:
                head_txt = data.split(b"\r\n\r\n", 1)[0].decode("latin-1", "ignore")
                cl = next((int(l.split(":", 1)[1]) for l in head_txt.split("\r\n")
                           if l.lower().startswith("content-length:")), 0)
            except Exception:
                cl = 0
            body_have = len(data.split(b"\r\n\r\n", 1)[-1]) if b"\r\n\r\n" in data else 0
            while body_have < cl:
                chunk = await asyncio.wait_for(reader.read(cl - body_have), timeout=3)
                if not chunk:
                    break
                data += chunk
                body_have = len(data.split(b"\r\n\r\n", 1)[-1]) if b"\r\n\r\n" in data else body_have

            method, path, body = self._parse_request(data)
            if debug:
                print(f"[lab] {method} {path} body_len={len(body)} cl={cl}", flush=True)
            status, text, ctype, extra_headers = self._route(method, path, body)
            if debug:
                print(f"[lab] -> {status} out_len={len(text)}", flush=True)
            head = (
                f"HTTP/1.1 {status} {'Found' if status == 302 else 'OK'}\r\n"
                f"Content-Type: {ctype}\r\n"
            ) + "".join(h + "\r\n" for h in extra_headers)
            head += f"Content-Length: {len(text)}\r\nConnection: close\r\n\r\n"
            writer.write(head.encode() + text)
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    # ── vulnerable routing ──────────────────────────────────────────────────

    def _route(self, method: str, path: str, body: bytes):
        sql_err = "You have an error in your SQL syntax; check the manual"
        H = "text/html"

        low_path = path.lower()
        if "../" in low_path or "..\\" in low_path or "%2e%2e" in low_path:
            return 200, b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n", H, []

        if path == "/" or path.startswith("/?"):
            q = ""
            if "?" in path:
                for kv in path.split("?", 1)[1].split("&"):
                    if kv.startswith("q="):
                        q = kv[2:]
            reflect = f"<p>Reflected input: {q}</p>" if q else ""
            html = (
                "<html><head><title>Vuln Lab</title>"
                "<meta name='generator' content='WordPress 6.4'></head><body>"
                + reflect +
                "<a href='/search?q=term'>search</a> "
                "<a href='/redirect?next=home'>redirect</a> "
                "<a href='/docs/index'>docs</a> "
                "<form action='/login' method='post'>"
                "<input name='username' value='test'><input name='password' value='test'>"
                "<input type='submit'></form></body></html>"
            )
            return 200, html.encode(), H, ["Set-Cookie: PHPSESSID=lab123; path=/"]

        if path.startswith("/search"):
            q = ""
            if "?" in path:
                for kv in path.split("?", 1)[1].split("&"):
                    if kv.startswith("q="):
                        q = kv[2:]
            out = f"<html><body>Results for: {q}</body></html>"
            if "'" in q or " OR " in q.upper() or "--" in q:
                out = f"<p>{sql_err}</p>" + out
            return 200, out.encode(), H, []

        if path.startswith("/login") and method == "POST":
            text = body.decode("latin-1", "ignore")
            if "'" in text or "OR" in text.upper():
                return 200, f"<p>{sql_err}</p>".encode(), H, []
            return 200, b"<html><body>Welcome</body></html>", H, []

        if path.startswith("/redirect"):
            target = ""
            if "?" in path:
                for kv in path.split("?", 1)[1].split("&"):
                    if kv.startswith(("next=", "url=", "redirect=")):
                        target = kv.split("=", 1)[1]
            if target.startswith(("http://", "https://")):
                return 302, b"", H, [f"Location: {target}"]
            return 200, b"<html><body>home</body></html>", H, []

        if path.startswith("/docs/index"):
            return 200, b"<html><body>docs index <a href='/'>home</a></body></html>", H, []

        if path.startswith("/xml") and method == "POST":
            decoded = body.decode("latin-1", "ignore")
            if "&" in decoded or "<!ENTITY" in decoded or "<!DOCTYPE" in decoded:
                out = ("XML Parsing Error: undefined entity\n<!--submitted-->\n" + decoded).encode()
                return 200, out, "application/xml", []

        return 404, b"<html><body>not found</body></html>", H, []
