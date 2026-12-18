"""Authorization scope: network tools only touch targets listed in scope.yaml.

This is a guard rail, not a suggestion. Scanning systems you do not own or
have written permission to test is illegal in most countries.
"""

from __future__ import annotations

import ipaddress
import os
import socket
from urllib.parse import urlparse

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None


class ScopeError(PermissionError):
    pass


def _scope_file() -> str:
    env = os.environ.get("SECPILOT_SCOPE")
    if env:
        return env
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for cand in (os.path.join(os.getcwd(), "scope.yaml"), os.path.join(here, "scope.yaml")):
        if os.path.exists(cand):
            return cand
    return os.path.join(here, "scope.yaml")


def load_scope() -> list[str]:
    path = _scope_file()
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if yaml is not None:
        data = yaml.safe_load(text) or {}
        items = data.get("authorized_targets") or []
    else:  # minimal fallback parser: "- item" lines
        items = [ln.strip()[2:].split("#")[0].strip() for ln in text.splitlines() if ln.strip().startswith("- ")]
    return [str(i).strip().lower() for i in items if str(i).strip()]


def host_of(target: str) -> str:
    t = target.strip()
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    return t.split("/")[0].split(":")[0].lower() if t.count(":") <= 1 else t.lower()


def _matches(host: str, entry: str) -> bool:
    # CIDR / IP entries
    try:
        net = ipaddress.ip_network(entry, strict=False)
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            try:
                return any(ipaddress.ip_address(a) in net for a in _resolve(host))
            except Exception:
                return False
    except ValueError:
        pass
    # Domain entries: exact or subdomain ("*.example.com" and "example.com" both cover subdomains)
    entry = entry.lstrip("*.")
    return host == entry or host.endswith("." + entry)


def _resolve(host: str) -> set[str]:
    return {ai[4][0] for ai in socket.getaddrinfo(host, None)}


def require_in_scope(target: str) -> str:
    """Return the hostname if authorized, else raise ScopeError."""
    host = host_of(target)
    if not host:
        raise ScopeError(f"Could not parse a host from {target!r}")
    scope = load_scope()
    if any(_matches(host, e) for e in scope):
        return host
    raise ScopeError(
        f"'{host}' is not in scope.yaml (authorized_targets). Only scan systems you own or "
        f"have written permission to test. Add it to {_scope_file()} if you are authorized."
    )
