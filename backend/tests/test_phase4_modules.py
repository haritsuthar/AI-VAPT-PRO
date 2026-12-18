"""
Phase 4 unit tests — authorization gate, fallback port scanner, WHOIS/RDAP
parsing, technology fingerprinting.

Every network-facing assertion runs against sockets/HTTP servers spun up
inside the test itself on 127.0.0.1 — no external targets are touched.
RDAP parsing is tested against a fixture document, not the network.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.authorization import authorize_target, _matches_scope_entry  # noqa: E402
from scanner.fallback_port_scanner import FallbackPortScanner, _parse_banner  # noqa: E402
from scanner.whois_lookup import parse_rdap  # noqa: E402
from scanner.tech_fingerprint import TechFingerprint  # noqa: E402


# ── Authorization gate ────────────────────────────────────────────────────────

class TestAuthorization:
    def test_loopback_always_authorized(self):
        ok, reason = authorize_target("127.0.0.1")
        assert ok is True
        assert "Local/lab" in reason

    def test_private_range_authorized(self):
        ok, _ = authorize_target("192.168.1.50")
        assert ok is True

    def test_public_target_denied_by_default(self):
        ok, reason = authorize_target("203.0.113.10")
        assert ok is False
        assert "denied by default" in reason

    def test_public_domain_denied_by_default(self):
        ok, _ = authorize_target("example.com")
        assert ok is False

    def test_scope_list_authorizes_domain(self):
        ok, reason = authorize_target("sub.example.com", scope=["example.com"])
        assert ok is True
        assert "explicit scan scope" in reason

    def test_scope_list_denies_other_domain(self):
        ok, _ = authorize_target("other.com", scope=["example.com"])
        assert ok is False

    def test_scope_cidr_authorizes_ip(self):
        ok, _ = authorize_target("203.0.113.10", scope=["203.0.113.0/24"])
        assert ok is True

    def test_invalid_target_denied_not_raised(self):
        ok, reason = authorize_target("not a target!!!")
        assert ok is False
        assert "Invalid target" in reason

    def test_env_scope_authorizes(self, monkeypatch):
        monkeypatch.setenv("AUTHORIZED_SCOPE", "203.0.113.10,example.com")
        ok, reason = authorize_target("203.0.113.10")
        assert ok is True
        assert "AUTHORIZED_SCOPE" in reason
        ok2, _ = authorize_target("example.com")
        assert ok2 is True

    def test_env_wildcard_disables_gate(self, monkeypatch):
        monkeypatch.setenv("AUTHORIZED_SCOPE", "*")
        ok, reason = authorize_target("203.0.113.10")
        assert ok is True
        assert "restriction disabled" in reason

    def test_url_scope_entry_matches_host(self):
        assert _matches_scope_entry("https://app.example.com/x", "url", "example.com") is True


# ── Fallback port scanner ─────────────────────────────────────────────────────

class TestFallbackPortScanner:
    async def _start_listener(self, port: int = 0):
        async def handle(reader, writer):
            try:
                await asyncio.wait_for(reader.read(256), timeout=2)
            except Exception:
                pass
            writer.write(
                b"HTTP/1.1 200 OK\r\nServer: pytest-lab/9.9\r\nContent-Length: 0\r\n\r\n"
            )
            await writer.drain()
            try:
                await asyncio.wait_for(reader.read(64), timeout=1)
            except Exception:
                pass
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", port)
        actual = server.sockets[0].getsockname()[1]
        return server, actual

    async def test_detects_open_port_with_banner(self):
        server, port = await self._start_listener()
        try:
            scanner = FallbackPortScanner("127.0.0.1", ports_override=[port, port + 1])
            result = await scanner.run()
        finally:
            server.close()
            await server.wait_closed()

        assert result["engine"] == "python-connect-fallback"
        ports = [p["port"] for p in result["open_ports"]]
        assert ports == [port]
        entry = result["open_ports"][0]
        assert entry["state"] == "open"
        assert entry["proto"] == "TCP"
        assert entry["product"] == "pytest-lab"
        assert entry["version"] == "9.9"
        assert "Server: pytest-lab" in entry["scripts"].get("http-banner", "")
        # OS detection honestly left empty by connect scans
        assert result["os_info"] == {}

    async def test_reports_nothing_when_all_closed(self):
        # bind nothing; probe an unlikely ephemeral pair
        scanner = FallbackPortScanner("127.0.0.1", ports_override=[1])
        result = await scanner.run()
        assert result["open_ports"] == []

    def test_banner_parser(self):
        parsed = _parse_banner(b"HTTP/1.1 404 Not Found\r\nServer: nginx/1.25\r\n\r\n")
        assert parsed["server"] == "nginx/1.25"
        assert parsed["banner_status"].startswith("HTTP/1.1 404")

    def test_preset_resolution_ranges(self):
        from scanner.fallback_port_scanner import _resolve_preset_ports
        assert _resolve_preset_ports("8-12", None) == [8, 9, 10, 11, 12]
        assert _resolve_preset_ports("top-100", None)  # non-empty builtin list
        assert _resolve_preset_ports("top-1000", None) is not None


# ── WHOIS / RDAP parsing (fixture, no network) ────────────────────────────────

RDAP_FIXTURE = {
    "ldhName": "example.com",
    "status": ["active"],
    "nameservers": [{"ldhName": "NS2.EXAMPLE.COM"}, {"ldhName": "NS1.EXAMPLE.COM"}],
    "events": [
        {"eventAction": "registration", "eventDate": "1995-01-01T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2026-01-01T00:00:00Z"},
    ],
    "entities": [
        {"roles": ["registrar"],
         "vcardArray": ["vcard", [["fn", {}, "text", "Resistrar Example LLC"]]]}
    ],
}


class TestWhoisParsing:
    def test_parse_rdap_fields(self):
        parsed = parse_rdap(RDAP_FIXTURE)
        assert parsed["domain"] == "example.com"
        assert parsed["status"] == ["active"]
        assert parsed["registrar"] == "Resistrar Example LLC"
        assert parsed["events"]["registration"] == "1995-01-01T00:00:00Z"
        assert parsed["nameservers"] == ["ns1.example.com", "ns2.example.com"]

    def test_parse_rdap_without_registrar(self):
        doc = {"ldhName": "x.test", "events": [], "entities": []}
        parsed = parse_rdap(doc)
        assert parsed["registrar"] is None
        assert parsed["events"] == {}


# ── Technology fingerprinting (local HTTP server) ─────────────────────────────

class TestTechFingerprint:
    async def _start_http(self):
        async def handle(reader, writer):
            await reader.read(4096)
            body = b'<html><meta name="generator" content="WordPress 6.4"></html>'
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: pytest-web/2.2\r\n"
                b"Set-Cookie: PHPSESSID=abc123; path=/\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
            )
            await writer.drain()
            await asyncio.sleep(0.2)
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        return server, server.sockets[0].getsockname()[1]

    async def test_detects_server_cookie_and_generator(self):
        server, port = await self._start_http()
        try:
            fp = TechFingerprint(f"http://127.0.0.1:{port}/")
            result = await fp.run()
        finally:
            server.close()
            await server.wait_closed()

        assert result["reachable"] is True
        names = [t["name"] for t in result["technologies"]]
        assert any("pytest-web" in n for n in names)
        assert "PHP" in names
        assert any("WordPress" in n for n in names)
        for tech in result["technologies"]:
            assert tech["evidence"]  # every detection carries real evidence

    async def test_unreachable_target_reports_error(self):
        fp = TechFingerprint("http://127.0.0.1:1/")
        result = await fp.run()
        assert result["reachable"] is False
        assert "error" in result
        assert result["technologies"] == []
