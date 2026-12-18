"""SecPilot MCP server - exposes the security tools to Claude Code (VS Code
extension or CLI) and any other MCP client.

Registered for this project in .mcp.json; run manually with:
    python -m secpilot mcp
"""

from __future__ import annotations

from typing import Any

try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer
except ImportError:  # MCP Python SDK 1.x
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore

from . import tools as T
from .scope import ScopeError

server = MCPServer(
    name="secpilot",
    instructions=(
        "Defensive security tools. Findings are leads - confirm by reading the code/config. "
        "check_website, check_ports and scan_vulnerabilities only work on targets listed in scope.yaml (systems the user owns). "
        "For any other site use check_website_public (passive, browser-level only). "
        "Secret values are masked; never try to recover them."
    ),
)


def _safe(fn, *args, **kwargs) -> dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except ScopeError as e:
        return {"error": f"OUT OF SCOPE: {e}"}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


@server.tool()
def scan_secrets(path: str = ".", max_findings: int = 200) -> dict:
    """Scan files for hard-coded secrets (cloud keys, API tokens, private keys, DB passwords, .env not gitignored). Values are masked."""
    return _safe(T.scan_secrets, path, max_findings)


@server.tool()
def scan_code(path: str = ".", use_external: bool = True) -> dict:
    """Static analysis for vulnerability patterns (SQLi, XSS, command injection, deserialization, TLS off, weak crypto...) in Python/JS/TS/PHP/Java/Go/Ruby/C#; runs semgrep/bandit if installed."""
    return _safe(T.scan_code, path, use_external)


@server.tool()
def scan_malware(path: str = ".", recent_days: int = 0, include_deps: bool = False, max_per_rule: int = 25) -> dict:
    """Universal malware & suspicious-code scan (any language/website): web shells, backdoors, obfuscated code, injected JS (iframes, miners, skimmers, redirects, spam), scripts in upload folders, images with code, executables, leftover backups, .htaccess persistence, inside .zip files, YARA if installed. Read-only."""
    return _safe(T.scan_malware, path, recent_days, include_deps, max_per_rule)


@server.tool()
def audit_dependencies(path: str = ".") -> dict:
    """Check dependency manifests/lockfiles against the OSV.dev vulnerability database (needs internet)."""
    return _safe(T.audit_dependencies, path)


@server.tool()
def audit_config(path: str = ".") -> dict:
    """Audit Dockerfiles, docker-compose, Kubernetes, Terraform, sshd_config, nginx and GitHub Actions for insecure settings."""
    return _safe(T.audit_config, path)


@server.tool()
def audit_local_host() -> dict:
    """Read-only hardening check of this machine: firewall, SSH, listening services, updates, disk encryption, AV."""
    return _safe(T.audit_local_host)


@server.tool()
def analyze_logs(path: str) -> dict:
    """Analyze auth logs (SSH brute force, logins after failures, sudo) and web access logs (SQLi/XSS/LFI/RCE/scanners)."""
    return _safe(T.analyze_logs, path)


@server.tool()
def lookup_vulnerability(query: str, max_results: int = 5) -> dict:
    """CVE details (NVD + CVSS + CISA KEV exploited status + EPSS), OSV/GHSA ids, or keyword search."""
    return _safe(T.lookup_vulnerability, query, max_results)


@server.tool()
def check_dns_email(domain: str, dkim_selectors: list[str] | None = None) -> dict:
    """SPF, DMARC, DKIM, MX, CAA and DNSSEC check for a domain (public DNS only)."""
    return _safe(T.check_dns_email, domain, dkim_selectors)


@server.tool()
def check_website(url: str, check_exposed_files: bool = True) -> dict:
    """TLS, security headers, cookies, HTTPS redirect and exposed .git/.env for a site in scope.yaml."""
    return _safe(T.check_website, url, check_exposed_files)


@server.tool()
def check_website_public(url: str) -> dict:
    """Passive check of ANY public website (no scope needed): TLS cert, security headers, cookie flags, HTTPS redirect, version leaks. Browser-level only: no hidden-file probes, no legacy-TLS tests, no ports."""
    return _safe(T.check_website_public, url)


@server.tool()
def check_ports(host: str, ports: list[int] | None = None) -> dict:
    """TCP connect check of common service ports on a host in scope.yaml (no exploitation)."""
    return _safe(T.check_ports, host, ports)


@server.tool()
def scan_vulnerabilities(target: str, ports: list[int] | None = None, nvd: bool = True, use_nmap: bool = False) -> dict:
    """Vulnerability scan of an in-scope IP/hostname/CIDR/range: open ports, service versions, matching CVEs (built-in + NVD), misconfigurations. No exploitation."""
    return _safe(T.scan_vulnerabilities, target, ports, nvd, use_nmap)


def main() -> None:
    server.run()  # stdio


if __name__ == "__main__":
    main()
