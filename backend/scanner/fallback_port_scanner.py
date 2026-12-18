"""
Pure-Python TCP connect port scanner — fallback engine used only when the
nmap binary is unavailable.

This is a REAL scanner: it opens TCP connections to the target and records
what actually happens. It performs:
  - Open-port detection (asyncio socket connect, bounded concurrency)
  - Service identification (port → service-name table)
  - Version detection (HTTP banner grab: sends HEAD, parses Server header)
  - Structured output identical in shape to the nmap-based scanner

Limitations versus nmap (documented, never hidden):
  - Connect scans only (-sT equivalent); no SYN/UDP/OS detection, no NSE
  - Banner version is HTTP-derived only; non-HTTP services show raw banner
    text or empty strings
  - 'top-100' preset has a built-in list; larger presets fall back to the
    top-100 list plus common high-value ports
"""

import asyncio
import logging
import socket
import string
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# nmap's top-100 TCP ports
TOP_100_PORTS = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139,
    143, 443, 993, 995, 1723, 587, 111, 995, 1433, 3306,
    8080, 8000, 8443, 53, 135, 5900, 6379, 25, 465, 21,
    22, 26, 143, 993, 995, 3306, 3389, 5432, 5900, 6379,
    8081, 10000, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49159,
    31337, 12345, 5000, 7000, 8008, 8888, 5985, 5986, 9200, 11211,
    1900, 20031, 27017, 32768, 5060, 5555, 5631, 5632, 5800, 6000,
    6666, 6667, 9100, 12174, 14500, 17500, 21456, 52869, 50000, 6040,
    10443, 22222, 13306, 16333, 23306, 26666, 30000, 31338, 40000, 54321,
]

# Ports that are commonly added for web-app labs regardless of preset
_EXTRA_LAB_PORTS = [3000, 4200, 5000, 8000, 8080, 8081, 8443, 8888, 9000, 9090]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "microsoft-ds", 465: "smtps",
    587: "submission", 993: "imaps", 995: "pop3s", 1433: "ms-sql-s",
    1723: "pptp", 1900: "upnp", 3000: "http", 3306: "mysql",
    3389: "ms-wbt-server", 4200: "http", 5000: "http", 5432: "postgresql",
    5555: "http", 5631: "pcanywhere", 5632: "pcanywhere-data", 5800: "vnc-http",
    5900: "vnc", 5985: "http", 5986: "https", 6379: "redis",
    6666: "irc", 6667: "irc", 7000: "http", 8000: "http-alt",
    8008: "http", 8080: "http-proxy", 8081: "http-proxy", 8443: "https-alt",
    8888: "http", 9000: "http", 9090: "http", 9100: "jetdirect",
    9200: "http", 10000: "http", 11211: "memcached", 27017: "mongodb",
    49152: "unknown", 5060: "sip", 52869: "unknown", 54321: "unknown",
}

_BANNER_TIMEOUT = 3.0
_CONNECT_TIMEOUT = 2.0
_MAX_CONCURRENCY = 200


def _resolve_preset_ports(port_range: str, ports_override: Optional[list]) -> List[int]:
    if ports_override:
        return sorted({int(p) for p in ports_override if str(p).isdigit()})

    key = (port_range or "top-100").strip().lower()

    # Numeric single port or ranges like "1-1024"
    if key.isdigit():
        return [int(key)]
    if "-" in key and all(part.strip().isdigit() for part in key.split("-", 1) if part):
        lo, hi = (int(part) for part in key.split("-", 1))
        hi = min(hi, 1024)  # cap lab connect-scans at 1024 to stay bounded
        return list(range(max(1, lo), hi + 1))

    # Presets: fall back to top-100 + common lab ports
    merged = sorted(set(TOP_100_PORTS) | set(_EXTRA_LAB_PORTS))
    return merged


def _parse_banner(raw: bytes) -> Dict[str, str]:
    """Extract Server header and status line from a raw HTTP banner."""
    out = {"banner_status": "", "server": ""}
    try:
        text = raw.decode("utf-8", errors="ignore")
    except Exception:
        return out
    lines = text.split("\r\n")
    if lines:
        out["banner_status"] = lines[0].strip()[:120]
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, _, val = line.partition(":")
        if name.strip().lower() == "server":
            out["server"] = val.strip()[:120]
            break
    return out


class FallbackPortScanner:
    """Asyncio TCP connect scanner producing nmap-shaped result dicts."""

    def __init__(self, target: str, port_range: str = "top-100",
                 ports_override: Optional[list] = None):
        self.target = target.strip()
        self.port_range = port_range
        self.ports_override = ports_override

    async def _grab_banner(self, host: str, port: int) -> Dict[str, str]:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=_BANNER_TIMEOUT
            )
        except Exception:
            return {}
        try:
            writer.write(
                f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: ai-vapt-pro/1.0\r\n\r\n".encode()
            )
            await writer.drain()
            try:
                raw = await asyncio.wait_for(reader.read(512), timeout=_BANNER_TIMEOUT)
            except Exception:
                raw = b""
            return _parse_banner(raw)
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _probe(self, host: str, port: int, sem: asyncio.Semaphore) -> Optional[dict]:
        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=_CONNECT_TIMEOUT
                )
                writer.close()
            except Exception:
                return None  # closed/filtered — record nothing

        entry = {
            "port": port,
            "proto": "TCP",
            "state": "open",
            "service": SERVICE_NAMES.get(port, "unknown"),
            "product": "",
            "version": "",
            "extrainfo": "",
            "cpe": "",
            "conf": 3,  # low-confidence method marker vs nmap -sV (10)
            "scripts": {},
        }

        banner = await self._grab_banner(host, port)
        server = banner.get("server", "")
        if server:
            entry["product"] = server.split("/")[0].strip()[:60] or ""
            entry["version"] = "/".join(server.split("/")[1:])[:60] if "/" in server else ""
            entry["extrainfo"] = f"HTTP banner: {banner.get('banner_status', '')}"
            entry["scripts"] = {"http-banner": f"Server: {server}"}
        elif banner.get("banner_status"):
            entry["extrainfo"] = f"Banner: {banner['banner_status']}"
        return entry

    async def run(self, progress_cb=None) -> Dict[str, Any]:
        host = self.target
        ports = _resolve_preset_ports(self.port_range, self.ports_override)

        if progress_cb:
            await progress_cb(
                f"[fallback-engine] python TCP connect scan of {host} on {len(ports)} port(s)"
            )

        # Host info — real reverse lookup, empty when unavailable
        host_info = {"ip": host, "hostname": "", "state": "up", "mac": "", "vendor": ""}
        try:
            host_info["hostname"] = socket.gethostbyaddr(host)[0]
        except Exception:
            pass

        sem = asyncio.Semaphore(_MAX_CONCURRENCY)
        results = await asyncio.gather(*[self._probe(host, p, sem) for p in ports])
        open_ports = [r for r in results if r]
        open_ports.sort(key=lambda e: e["port"])

        if progress_cb:
            await progress_cb(
                f"[fallback-engine] scan finished — {len(open_ports)} open port(s) on {host}"
            )

        return {
            "target": self.target,
            "host_info": host_info,
            "os_info": {},  # connect scans cannot detect OS — left empty on purpose
            "open_ports": open_ports,
            "traceroute": [],
            "scan_args": "python-asyncio connect scan (nmap unavailable)",
            "engine": "python-connect-fallback",
            "nmap_available": False,
        }
