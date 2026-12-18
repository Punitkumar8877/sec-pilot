"""Tool registry shared by the standalone agent, the MCP server and the CLI."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from .code import scan_code
from .config import audit_config
from .cve import lookup_vulnerability
from .deps import audit_dependencies
from .host import audit_local_host
from .logs import analyze_logs
from .malware import scan_malware
from .network import check_dns_email, check_ports
from .secrets import scan_secrets
from .vulnscan import scan_vulnerabilities
from .web import check_website, check_website_public


@dataclass
class Tool:
    name: str
    func: Callable[..., Any]
    description: str
    schema: dict
    touches_network_target: bool = False  # sends traffic to a target system -> needs approval + scope
    uses_internet: bool = False           # calls public APIs (OSV, NVD, DNS-over-HTTPS)


def _obj(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


PATH = {"type": "string", "description": "File or folder path (relative to the workspace or absolute). Default '.'"}

TOOLS: list[Tool] = [
    Tool("scan_secrets", scan_secrets,
         "Scan files for hard-coded secrets: cloud keys, API tokens, private keys, DB passwords, .env files not "
         "in .gitignore. Values come back masked. Use on any codebase before committing/publishing.",
         _obj({"path": PATH, "max_findings": {"type": "integer", "description": "Cap on findings (default 200)"}})),
    Tool("scan_code", scan_code,
         "Static analysis for vulnerability patterns (SQLi, XSS, command injection, unsafe deserialization, "
         "disabled TLS checks, weak crypto, SSTI, path traversal...) in Python/JS/TS/PHP/Java/Go/Ruby/C#. Also runs "
         "semgrep/bandit when installed. Hits are leads: read the code to confirm.",
         _obj({"path": PATH, "use_external": {"type": "boolean", "description": "Run semgrep/bandit if installed (default true)"}})),
    Tool("scan_malware", scan_malware,
         "Universal malware & suspicious-code scan of a folder (any language/website): web shells & backdoors (PHP, ASP, "
         "JSP, Python, Node, shell, PowerShell), obfuscated/encoded code, injected site malware (hidden iframes, crypto "
         "miners, card skimmers, device/referrer redirects, spam), scripts in upload folders, images containing code, "
         "double extensions, executables, leftover backups/DB dumps, .htaccess/.user.ini persistence, inside .zip files, "
         "plus YARA rules if installed. Read-only. Hits are leads: open the file to confirm.",
         _obj({"path": PATH,
               "recent_days": {"type": "integer", "description": "Also list files changed in the last N days (useful after a hack)"},
               "include_deps": {"type": "boolean", "description": "Also scan node_modules/site-packages (slower; default false)"},
               "max_per_rule": {"type": "integer", "description": "Max listed hits per rule (default 25)"}})),
    Tool("audit_dependencies", audit_dependencies,
         "Check dependency manifests/lockfiles (requirements.txt, package-lock.json, go.mod, Cargo.lock, composer.lock, "
         "Gemfile.lock, poetry.lock...) against the OSV.dev vulnerability database. Reports vulnerable versions with fix versions.",
         _obj({"path": PATH}), uses_internet=True),
    Tool("audit_config", audit_config,
         "Audit infrastructure/config files for insecure settings: Dockerfiles, docker-compose, Kubernetes manifests, "
         "Terraform (AWS/GCP/Azure), sshd_config, nginx, GitHub Actions workflows.",
         _obj({"path": PATH})),
    Tool("audit_local_host", audit_local_host,
         "Read-only hardening check of the machine SecPilot runs on (Linux/macOS/Windows): firewall, SSH config, "
         "listening services, pending security updates, disk encryption, Defender/Gatekeeper, key permissions.",
         _obj({})),
    Tool("analyze_logs", analyze_logs,
         "Analyze a log file or folder: SSH brute force & successful logins after failures (auth.log/secure), web attacks "
         "(SQLi/XSS/LFI/RCE/Log4Shell/scanners) in nginx/Apache access logs, and suspicious sudo/user activity.",
         _obj({"path": {"type": "string", "description": "Log file or folder (supports .gz)"}}, ["path"])),
    Tool("lookup_vulnerability", lookup_vulnerability,
         "Threat intel for a CVE (NVD details + CVSS + CISA KEV 'actively exploited' + EPSS probability), an OSV/GHSA id, "
         "or a keyword search like 'openssh 9.6'.",
         _obj({"query": {"type": "string", "description": "CVE-2024-3094, GHSA-xxxx, or keywords"},
               "max_results": {"type": "integer", "description": "For keyword search (default 5)"}}, ["query"]),
         uses_internet=True),
    Tool("check_dns_email", check_dns_email,
         "Check a domain's email-spoofing protection and DNS hygiene: SPF, DMARC, DKIM, MX, CAA, DNSSEC. "
         "Uses public DNS only (passive).",
         _obj({"domain": {"type": "string"},
               "dkim_selectors": {"type": "array", "items": {"type": "string"}, "description": "Known DKIM selectors to check"}}, ["domain"]),
         uses_internet=True),
    Tool("check_website", check_website,
         "Check a website the user OWNS (must be in scope.yaml): TLS cert expiry & legacy protocols, security headers "
         "(HSTS, CSP, X-Frame-Options...), cookie flags, HTTP->HTTPS redirect, exposed .git/.env files.",
         _obj({"url": {"type": "string"},
               "check_exposed_files": {"type": "boolean", "description": "Probe a few sensitive paths like /.git/HEAD (default true)"}}, ["url"]),
         touches_network_target=True),
    Tool("check_website_public", check_website_public,
         "Passive check of ANY public website (no scope needed): TLS certificate validity/expiry, security headers, "
         "cookie flags, HTTP->HTTPS redirect, version leaks in headers. Only what a normal browser visit sees - "
         "no hidden-file probing, no legacy-TLS tests, no ports. Use for sites the user does not own.",
         _obj({"url": {"type": "string"}}, ["url"]),
         uses_internet=True),
    Tool("check_ports", check_ports,
         "TCP connect check of common service ports on a host the user OWNS (must be in scope.yaml); flags exposed "
         "databases, RDP, SMB, Docker API, Redis, etc. No exploitation.",
         _obj({"host": {"type": "string"},
               "ports": {"type": "array", "items": {"type": "integer"}, "description": "Custom port list (default: ~35 common ports)"}}, ["host"]),
         touches_network_target=True),
    Tool("scan_vulnerabilities", scan_vulnerabilities,
         "Network vulnerability scan of an IP, hostname, CIDR (e.g. 192.168.1.0/24) or range (10.0.0.5-20) the user OWNS "
         "(every host must be in scope.yaml): finds open ports, identifies services/versions from banners (or nmap -sV), "
         "matches them to known CVEs (built-in rules + live NVD), and flags misconfigurations (no-auth Redis/Docker API/"
         "Elasticsearch, anonymous FTP, legacy TLS, exposed RDP/SMB/DBs). No exploitation.",
         _obj({"target": {"type": "string"},
               "ports": {"type": "array", "items": {"type": "integer"}, "description": "Ports to scan (default: 42 common ports)"},
               "nvd": {"type": "boolean", "description": "Also query NVD for CVEs per detected version (default true; slower)"},
               "use_nmap": {"type": "boolean", "description": "Use nmap -sV if installed (default false)"}}, ["target"]),
         touches_network_target=True),
]

BY_NAME = {t.name: t for t in TOOLS}


def validate_input(tool: Tool, args: Any) -> str | None:
    """Light JSON-schema check. Returns an error string or None."""
    if not isinstance(args, dict):
        return "input must be an object"
    props = tool.schema["properties"]
    for r in tool.schema.get("required", []):
        if r not in args:
            return f"missing required field '{r}'"
    types = {"string": str, "integer": int, "boolean": bool, "array": list, "object": dict}
    for k, v in args.items():
        if k not in props:
            return f"unknown field '{k}'"
        want = types.get(props[k].get("type"))
        if want and not isinstance(v, want) or (want is int and isinstance(v, bool)):
            return f"field '{k}' must be {props[k]['type']}"
    return None
