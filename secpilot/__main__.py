"""SecPilot command line.

  python -m secpilot chat                        Interactive Claude security agent
  python -m secpilot ask "audit ./app" [--report r.md]
  python -m secpilot mcp                         Run the MCP server (used by Claude Code / VS Code)

  Direct checks (no AI, no API key needed):
  python -m secpilot scan [path]                 secrets + code + deps + config + malware in one go
  python -m secpilot malware [path] [--recent-days 30]   backdoors, injected/obfuscated code, suspicious files
  python -m secpilot secrets|code|deps|config [path]
  python -m secpilot host                        Harden-check this machine
  python -m secpilot logs <file-or-dir>
  python -m secpilot cve <CVE-id | keywords>
  python -m secpilot dns <domain>
  python -m secpilot web <url>                   (target must be in scope.yaml)
  python -m secpilot web <url> --public          any site, passive: TLS, headers, cookies, redirect
  python -m secpilot ports <host> [--ports 22,80,443]
  python -m secpilot vulnscan <ip|host|cidr|range> [--ports ..] [--no-nvd] [--nmap]
  python -m secpilot dashboard                   Web dashboard for the vulnerability scanner

  Add --export report.{json,csv,html,pdf} to any check to save a report.

  Add --json for machine-readable output, --fail-on high to use in CI.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .findings import SEVERITY_ORDER

COLORS = {"critical": "\033[1;41;97m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def _print(result: dict, use_color: bool) -> None:
    if "findings" not in result:  # e.g. cve lookup
        print(json.dumps(result, indent=2, default=str))
        return
    c = (lambda s: COLORS.get(s, "")) if use_color else (lambda s: "")
    r = RESET if use_color else ""
    print(f"\n== {result['tool']} :: {result['target']}")
    print("   summary: " + ", ".join(f"{k}={v}" for k, v in result["summary"].items()))
    if result.get("services"):
        print(f"\n   {'HOST':<16}{'PORT':<11}{'SERVICE':<15}{'PRODUCT / VERSION':<38}RISK")
        for s in result["services"]:
            print(f"   {s['host']:<16}{str(s['port']) + '/tcp':<11}{s['service']:<15}{(s['product'] or s['banner'])[:36]:<38}"
                  f"{c(s['risk'])}{s['risk'].upper()}{r}")
        print()
    for f in result["findings"]:
        print(f"  {c(f['severity'])}[{f['severity'].upper():8}]{r} {f['title']}")
        if f.get("location"):
            print(f"             at  {f['location']}")
        if f.get("detail"):
            print(f"             >>  {f['detail'][:200]}")
        if f.get("fix"):
            print(f"             fix {f['fix'][:240]}")
    if result.get("upgrade_plan"):
        print("\n   upgrade plan (one upgrade per package clears these advisories):")
        for line in result["upgrade_plan"]:
            print(f"     - {line}")
    for k in ("error", "note", "tip"):
        if result.get(k):
            print(f"   {k}: {result[k]}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="secpilot", description="Defensive security copilot",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--json", action="store_true", help="JSON output")
        sp.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="exit 1 if any finding at/above this severity (CI)")
        sp.add_argument("--export", metavar="FILE", help="save report: .json .csv .html .pdf")

    for name in ("scan", "secrets", "code", "deps", "config"):  # "malware" has its own parser below
        sp = sub.add_parser(name)
        sp.add_argument("path", nargs="?", default=".")
        common(sp)
    sp = sub.add_parser("malware", help="malware / backdoor / suspicious-code scan of a folder")
    sp.add_argument("path", nargs="?", default=".")
    sp.add_argument("--recent-days", type=int, default=0, help="also list files changed in the last N days")
    sp.add_argument("--include-deps", action="store_true", help="also scan node_modules / site-packages")
    sp.add_argument("--max-per-rule", type=int, default=25); common(sp)
    common(sub.add_parser("host"))
    sp = sub.add_parser("logs"); sp.add_argument("path"); common(sp)
    sp = sub.add_parser("cve"); sp.add_argument("query", nargs="+"); common(sp)
    sp = sub.add_parser("dns"); sp.add_argument("domain"); sp.add_argument("--dkim", help="comma-separated selectors"); common(sp)
    sp = sub.add_parser("web"); sp.add_argument("url"); sp.add_argument("--no-exposed-files", action="store_true")
    sp.add_argument("--public", action="store_true", help="passive check of any site (no scope needed): browser-level only"); common(sp)
    sp = sub.add_parser("ports"); sp.add_argument("host"); sp.add_argument("--ports", help="comma-separated"); common(sp)
    sp = sub.add_parser("vulnscan", help="network vulnerability scan (in-scope targets)")
    sp.add_argument("target"); sp.add_argument("--ports", help="comma-separated (default: 42 common ports)")
    sp.add_argument("--no-nvd", action="store_true", help="skip live NVD lookups (built-in CVE rules only)")
    sp.add_argument("--nmap", action="store_true", help="use nmap -sV if installed"); common(sp)
    sp = sub.add_parser("dashboard", help="web dashboard on http://127.0.0.1:8787")
    sp.add_argument("--port", type=int, default=8787); sp.add_argument("--no-browser", action="store_true")

    for name in ("chat", "ask"):
        sp = sub.add_parser(name)
        if name == "ask":
            sp.add_argument("prompt")
            sp.add_argument("--report", help="save final answer to this Markdown file")
        sp.add_argument("--workspace", "-w", default=".", help="folder the agent works in (default: cwd)")
        sp.add_argument("--model", default=os.environ.get("SECPILOT_MODEL", "claude-opus-5-5"))
        sp.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
        sp.add_argument("--yes", action="store_true", help="auto-approve network checks on in-scope targets")
    sub.add_parser("mcp", help="run the MCP server over stdio")

    a = p.parse_args(argv)

    if a.cmd == "chat":
        from .agent import chat
        chat(a.workspace, a.model, a.yes, a.effort)
        return 0
    if a.cmd == "ask":
        from .agent import ask
        return ask(a.prompt, a.workspace, a.model, a.yes, a.effort, a.report)
    if a.cmd == "dashboard":
        from .dashboard import serve
        serve(a.port, not a.no_browser)
        return 0
    if a.cmd == "mcp":
        from .mcp_server import main as mcp_main
        mcp_main()
        return 0

    from . import tools as T
    from .scope import ScopeError

    try:
        if a.cmd == "scan":
            results = [T.scan_secrets(a.path), T.scan_code(a.path), T.audit_dependencies(a.path), T.audit_config(a.path),
                       T.scan_malware(a.path)]
        else:
            results = [{
                "secrets": lambda: T.scan_secrets(a.path),
                "code": lambda: T.scan_code(a.path),
                "deps": lambda: T.audit_dependencies(a.path),
                "config": lambda: T.audit_config(a.path),
                "malware": lambda: T.scan_malware(a.path, a.recent_days, a.include_deps, a.max_per_rule),
                "host": lambda: T.audit_local_host(),
                "logs": lambda: T.analyze_logs(a.path),
                "cve": lambda: T.lookup_vulnerability(" ".join(a.query)),
                "dns": lambda: T.check_dns_email(a.domain, a.dkim.split(",") if a.dkim else None),
                "web": lambda: T.check_website_public(a.url) if a.public else T.check_website(a.url, not a.no_exposed_files),
                "ports": lambda: T.check_ports(a.host, [int(x) for x in a.ports.split(",")] if a.ports else None),
                "vulnscan": lambda: T.scan_vulnerabilities(a.target, [int(x) for x in a.ports.split(",")] if a.ports else None,
                                                           not a.no_nvd, a.nmap),
            }[a.cmd]()]
    except ScopeError as e:
        print(f"OUT OF SCOPE: {e}", file=sys.stderr)
        return 3
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    if a.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2, default=str))
    else:
        color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        for r in results:
            _print(r, color)
    if a.export:
        from .export import export
        try:
            print(f"\nReport saved: {export(results if len(results) > 1 else results[0], a.export, f'{a.cmd} report')}")
        except (RuntimeError, ValueError) as e:
            print(f"Export failed: {e}", file=sys.stderr)
    if a.fail_on:
        limit = SEVERITY_ORDER[a.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 9) <= limit for r in results for f in r.get("findings", [])):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
