"""Network exposure checks for systems you own.

  * check_ports      - TCP connect check of common service ports (scope-restricted)
  * check_dns_email  - SPF / DMARC / DKIM / CAA / DNSSEC / MX via DNS-over-HTTPS
                       (public DNS data only - nothing is sent to the target)
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from ..findings import Finding, report
from ..http import get_json
from ..scope import require_in_scope

COMMON_PORTS = {
    21: ("FTP", "high", "Plain-text FTP. Replace with SFTP."),
    22: ("SSH", "info", "Make sure password auth is off and fail2ban/allow-listing is on."),
    23: ("Telnet", "critical", "Plain-text remote shell. Disable it."),
    25: ("SMTP", "info", "Only expected on mail servers; ensure it's not an open relay."),
    53: ("DNS", "info", "Only expected on DNS servers; disable open recursion."),
    80: ("HTTP", "info", "Should redirect to HTTPS."),
    110: ("POP3", "medium", "Plain-text mail protocol; use POP3S (995)."),
    111: ("rpcbind", "medium", "RPC portmapper should not be internet-facing."),
    135: ("MS RPC", "high", "Should never be internet-facing."),
    139: ("NetBIOS", "high", "Should never be internet-facing."),
    143: ("IMAP", "medium", "Plain-text mail protocol; use IMAPS (993)."),
    443: ("HTTPS", "info", "Expected for web servers."),
    445: ("SMB", "critical", "SMB exposed to the internet (ransomware vector). Block it."),
    1433: ("MSSQL", "high", "Database exposed; restrict to app servers/VPN."),
    1521: ("Oracle DB", "high", "Database exposed; restrict to app servers/VPN."),
    2375: ("Docker API (no TLS)", "critical", "Unauthenticated Docker API = full host takeover. Close immediately."),
    2379: ("etcd", "critical", "etcd holds cluster secrets. Never expose."),
    3000: ("Dev server / Grafana", "low", "Confirm this should be public."),
    3306: ("MySQL", "high", "Database exposed; restrict to app servers/VPN."),
    3389: ("RDP", "high", "RDP is a top ransomware entry point. Put it behind VPN/gateway + MFA."),
    5000: ("Dev server", "low", "Confirm this should be public."),
    5432: ("PostgreSQL", "high", "Database exposed; restrict to app servers/VPN."),
    5900: ("VNC", "high", "Remote desktop exposed; use VPN."),
    5984: ("CouchDB", "high", "Database exposed."),
    6379: ("Redis", "critical", "Redis is often unauthenticated. Bind to localhost / require auth."),
    6443: ("Kubernetes API", "medium", "Restrict API server access by IP."),
    8080: ("HTTP alt", "low", "Confirm this should be public (admin panels often live here)."),
    8443: ("HTTPS alt", "low", "Confirm this should be public."),
    9000: ("Admin/PHP-FPM/MinIO", "medium", "Confirm this should be public."),
    9200: ("Elasticsearch", "critical", "Often unauthenticated data store. Restrict access."),
    10250: ("Kubelet API", "critical", "Kubelet exposure allows node takeover."),
    11211: ("Memcached", "critical", "Unauthenticated; DDoS amplification. Restrict access."),
    27017: ("MongoDB", "critical", "Often unauthenticated. Restrict access + enable auth."),
}


def _probe(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_ports(host: str, ports: list[int] | None = None, timeout: float = 1.5) -> dict:
    """TCP connect check (no SYN tricks, no exploitation) on an authorized host."""
    host = require_in_scope(host)
    plist = sorted(set(ports or COMMON_PORTS.keys()))[:200]
    with ThreadPoolExecutor(max_workers=32) as ex:
        results = list(ex.map(lambda pt: (pt, _probe(host, pt, timeout)), plist))
    open_ports = [pt for pt, ok in results if ok]
    findings = []
    for pt in open_ports:
        name, sev, advice = COMMON_PORTS.get(pt, (f"port {pt}", "low", "Confirm this service should be reachable."))
        findings.append(Finding(sev, f"Open: {pt}/tcp ({name})", f"{host}:{pt}", "", advice, "open-port"))
    return report("check_ports", host, findings, ports_checked=len(plist), open_ports=open_ports,
                  note="Results reflect reachability from THIS machine. Run from outside your network to see what the internet sees.")


def _doh(name: str, rtype: str) -> dict:
    urls = [f"https://dns.google/resolve?name={quote(name)}&type={rtype}",
            f"https://cloudflare-dns.com/dns-query?name={quote(name)}&type={rtype}"]
    last = None
    for u in urls:
        try:
            return get_json(u, timeout=10, headers={"Accept": "application/dns-json"})
        except Exception as e:  # try next resolver
            last = e
    raise RuntimeError(f"DNS-over-HTTPS lookup failed: {last}")


def _txt(name: str) -> list[str]:
    d = _doh(name, "TXT")
    return [a["data"].replace('" "', "").strip('"') for a in d.get("Answer", []) or [] if a.get("type") == 16]


def check_dns_email(domain: str, dkim_selectors: list[str] | None = None) -> dict:
    """Email-spoofing and DNS hygiene: SPF, DMARC, DKIM, MX, CAA, DNSSEC."""
    domain = domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    f: list[Finding] = []
    meta: dict = {}
    try:
        mx = _doh(domain, "MX")
        meta["dnssec_validated"] = bool(mx.get("AD"))
        mx_records = [a["data"] for a in mx.get("Answer", []) or [] if a.get("type") == 15]
        meta["mx"] = mx_records
        txt = _txt(domain)
    except Exception as e:
        return report("check_dns_email", domain, [Finding("info", "DNS lookup failed", domain, str(e)[:200])])

    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    meta["spf"] = spf
    if not spf:
        f.append(Finding("high", "No SPF record", domain, "Anyone can send mail pretending to be this domain.",
                         'Add TXT: "v=spf1 include:<your mail provider> -all" (or "v=spf1 -all" if the domain sends no mail).', "spf-missing"))
    elif len(spf) > 1:
        f.append(Finding("high", "Multiple SPF records (SPF is invalid)", domain, str(spf), "Merge into one v=spf1 record.", "spf-multi"))
    else:
        s = spf[0]
        if "+all" in s:
            f.append(Finding("critical", "SPF allows every server (+all)", domain, s, "Use -all (or ~all while testing).", "spf-plusall"))
        elif "?all" in s or not s.rstrip().endswith(("-all", "~all")) and "redirect=" not in s:
            f.append(Finding("medium", "SPF does not end with -all/~all", domain, s, "End the record with -all.", "spf-weak"))
        if s.count("include:") + s.count("a:") + s.count("mx") + s.count("exists:") > 10:
            f.append(Finding("medium", "SPF may exceed the 10 DNS-lookup limit", domain, s, "Flatten includes.", "spf-lookups"))

    dmarc = [t for t in _txt(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    meta["dmarc"] = dmarc
    if not dmarc:
        f.append(Finding("high", "No DMARC record", f"_dmarc.{domain}", "Receivers have no policy for spoofed mail.",
                         'Add TXT at _dmarc: "v=DMARC1; p=quarantine; rua=mailto:dmarc@' + domain + '" then move to p=reject.', "dmarc-missing"))
    else:
        d = dmarc[0].lower().replace(" ", "")
        if "p=none" in d:
            f.append(Finding("medium", "DMARC policy is p=none (monitor only)", f"_dmarc.{domain}", dmarc[0], "After reviewing reports, move to p=quarantine then p=reject.", "dmarc-none"))
        if "rua=" not in d:
            f.append(Finding("low", "DMARC has no aggregate report address (rua)", f"_dmarc.{domain}", dmarc[0], "Add rua=mailto:... to get reports.", "dmarc-rua"))
        if "pct=" in d and "pct=100" not in d:
            f.append(Finding("low", "DMARC applies to only part of the mail (pct<100)", f"_dmarc.{domain}", dmarc[0], "Raise to pct=100.", "dmarc-pct"))

    sels = dkim_selectors or ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim"]
    found = []
    for s in sels:
        try:
            if any("p=" in t for t in _txt(f"{s}._domainkey.{domain}")):
                found.append(s)
        except Exception:
            pass
    meta["dkim_selectors_found"] = found
    if meta.get("mx") and not found:
        f.append(Finding("low", "No DKIM key found for common selectors", domain, f"tried: {', '.join(sels)}",
                         "Enable DKIM signing at your mail provider (pass your real selector via dkim_selectors to re-check).", "dkim"))

    try:
        caa = [a["data"] for a in _doh(domain, "CAA").get("Answer", []) or [] if a.get("type") == 257]
    except Exception:
        caa = []
    meta["caa"] = caa
    if not caa:
        f.append(Finding("low", "No CAA record", domain, "Any CA may issue certificates for this domain.", 'Add CAA: 0 issue "letsencrypt.org" (your CA).', "caa"))
    if not meta.get("dnssec_validated"):
        f.append(Finding("info", "DNSSEC not enabled/validated", domain, "", "Enable DNSSEC at your registrar/DNS host if supported.", "dnssec"))
    return report("check_dns_email", domain, f, **meta)
