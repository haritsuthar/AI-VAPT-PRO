"""
WHOIS / RDAP domain registration lookup.

Uses RDAP (Registration Data Access Protocol), the HTTPS successor to
port-43 WHOIS. Queries the public rdap.org redirector, which forwards to
the authoritative registry server for the domain. Purely passive: a single
read-only HTTPS GET, no packets to the target itself.

Every field in the returned dict comes straight from the registry
response. If RDAP returns nothing (unsupported TLD, network failure),
an error dict is returned — nothing is invented.
"""

import asyncio
import logging
from typing import Any, Dict, Optional, Optional

import aiohttp

logger = logging.getLogger(__name__)

RDAP_ENDPOINTS = [
    # public redirector — forwards to the authoritative registry
    "https://rdap.org/domain/{domain}",
]
# Registry-specific fallbacks used when the redirector refuses the request
# (some registries reject unknown user agents with HTTP 403).
RDAP_REGISTRY_FALLBACKS = {
    "com": "https://rdap.verisign.com/com/v1/domain/{domain}",
    "net": "https://rdap.verisign.com/net/v1/domain/{domain}",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/{domain}",
}
_USER_AGENT = "ai-vapt-pro/1.0 (RDAP domain lookup)"
_TIMEOUT = aiohttp.ClientTimeout(total=15)


def parse_rdap(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Extract the fields we expose from an RDAP JSON document."""
    out: Dict[str, Any] = {
        "source": "RDAP (rdap.org)",
        "domain": doc.get("ldhName", ""),
        "status": doc.get("status", []),
        "nameservers": sorted(
            str(ns.get("ldhName", "")).lower()
            for ns in doc.get("nameservers", [])
            if ns.get("ldhName")
        ),
        "events": {},
        "registrar": None,
    }

    for ev in doc.get("events", []):
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            out["events"][action] = date

    for ent in doc.get("entities", []):
        roles = [str(r).lower() for r in ent.get("roles", [])]
        if "registrar" in roles:
            vcard = ent.get("vcardArray") or []
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for field in vcard[1]:
                    # field like ["fn", {}, "text", "Example Registrar Inc."]
                    if len(field) >= 4 and field[0] == "fn":
                        out["registrar"] = field[3]
                        break
            if out["registrar"]:
                break

    return out


class WhoisLookup:
    """Passive RDAP lookup for domain registration data."""

    def __init__(self, domain: str):
        # strip scheme/path if a URL was passed
        domain = domain.strip().lower()
        if "://" in domain:
            from urllib.parse import urlparse
            domain = urlparse(domain).netloc
        self.domain = domain.split("/")[0].split(":")[0]

    async def run(self) -> Dict[str, Any]:
        tld = self.domain.rsplit(".", 1)[-1] if "." in self.domain else ""
        urls = [RDAP_ENDPOINTS[0].format(domain=self.domain)]
        fallback = RDAP_REGISTRY_FALLBACKS.get(tld)
        if fallback:
            urls.append(fallback.format(domain=self.domain))

        headers = {"User-Agent": _USER_AGENT, "Accept": "application/rdap+json, application/json"}
        last_status: Optional[int] = None

        try:
            async with aiohttp.ClientSession(timeout=_TIMEOUT, headers=headers) as session:
                for url in urls:
                    try:
                        async with session.get(url) as resp:
                            last_status = resp.status
                            if resp.status == 404:
                                return {
                                    "domain": self.domain,
                                    "error": f"No RDAP record for '{self.domain}' (unsupported TLD or unregistered domain).",
                                }
                            if resp.status != 200:
                                continue  # try the next endpoint
                            doc = await resp.json(content_type=None)
                            break
                    except asyncio.TimeoutError:
                        continue
                else:
                    return {
                        "domain": self.domain,
                        "error": f"RDAP lookup failed (last HTTP status: {last_status}).",
                    }
        except asyncio.TimeoutError:
            return {"domain": self.domain, "error": "RDAP request timed out."}
        except Exception as exc:  # network/DNS failure — report, never fabricate
            return {"domain": self.domain, "error": f"RDAP lookup failed: {exc}"}

        try:
            parsed = parse_rdap(doc)
        except Exception as exc:
            return {"domain": self.domain, "error": f"Failed to parse RDAP response: {exc}"}

        parsed["domain"] = self.domain
        return parsed


async def lookup_domain(domain: str) -> Dict[str, Any]:
    """Convenience wrapper."""
    return await WhoisLookup(domain).run()
