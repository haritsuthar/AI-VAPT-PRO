"""
Target authorization for active (intrusive) scans.

Deny-by-default policy for public internet targets:
  ALLOWED without any configuration:
    - Loopback addresses (127.0.0.0/8, ::1)          — local lab services
    - RFC1918 private ranges (10/8, 172.16/12, 192.168/16) and link-local
  Everything else (public IPs, public domains) requires ONE of:
    - An explicit per-request `scope` list containing the target
    - The AUTHORIZED_SCOPE environment variable (comma-separated domains,
      IPs or CIDR ranges). The value "*" disables the restriction.

Passive scans (OSINT/DNS only) are never gated here — they send no
intrusive packets to the target.
"""

import ipaddress
import os
from typing import Optional, Tuple

from .scope import normalize_target, validate_scope

_LOOPBACK_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]
_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def _is_local_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if any(ip in net for net in _LOOPBACK_NETS):
        return True
    if any(ip in net for net in _PRIVATE_NETS):
        return True
    return False


def _env_scope() -> list[str]:
    raw = os.environ.get("AUTHORIZED_SCOPE", "")
    return [s.strip() for s in raw.split(",") if s.strip()]


def _matches_scope_entry(target: str, target_type: str, entry: str) -> bool:
    entry = entry.strip().lower()
    if not entry:
        return False

    if target_type == "ip":
        try:
            ip = ipaddress.ip_address(target)
            if "/" in entry:
                return ip in ipaddress.ip_network(entry, strict=False)
            return target == entry
        except ValueError:
            return False

    # domain / url — allow the apex and any subdomain of it
    host = target.lower()
    if target_type == "url":
        from urllib.parse import urlparse
        host = urlparse(target).netloc.lower()
    return host == entry or host.endswith(f".{entry}")


def _host_of_url(target: str) -> Optional[str]:
    from urllib.parse import urlparse
    try:
        return (urlparse(target).hostname or "").lower()
    except Exception:
        return None


def authorize_target(target: str, scope: Optional[list[str]] = None) -> Tuple[bool, str]:
    """
    Decide whether an ACTIVE scan of `target` is authorized.

    Returns (authorized, reason). Never raises for invalid targets —
    invalid targets are denied with the parse error as the reason.
    """
    try:
        norm, ttype = normalize_target(target)
    except ValueError as exc:
        return False, f"Invalid target: {exc}"

    # 1. Explicit request-level scope list always wins (exact tool semantics)
    if scope:
        if validate_scope(norm, scope):
            return True, "Target present in explicit scan scope."
        return False, f"Target '{norm}' is not in the provided scope list."

    # 2. Local / lab targets are always allowed — IPs and loopback-hosted URLs
    if ttype == "ip" and _is_local_ip(norm):
        return True, "Local/lab address (loopback or private range) — allowed for lab scanning."
    if ttype == "url":
        host = _host_of_url(norm) or ""
        if host in ("localhost", "::1") or (host and _is_local_ip(host)):
            return True, "Local/lab URL (loopback or private host) — allowed for lab scanning."

    # 3. Environment allow-list
    env_scope = _env_scope()
    if "*" in env_scope:
        return True, "AUTHORIZED_SCOPE=* — restriction disabled by configuration."
    for entry in env_scope:
        if _matches_scope_entry(norm, ttype, entry):
            return True, f"Target allowed by AUTHORIZED_SCOPE entry '{entry}'."

    # 4. Deny by default for anything public
    return False, (
        f"Active scanning of public target '{norm}' is denied by default. "
        "Authorize it by passing an explicit scope list for the scan, or by "
        "listing it in the AUTHORIZED_SCOPE environment variable."
    )
