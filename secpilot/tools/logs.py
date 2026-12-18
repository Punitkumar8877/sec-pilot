"""Analyze logs for attacks and suspicious activity.

Understands:
  * Linux auth logs (auth.log / secure / journalctl -u ssh output)
  * Web access logs (nginx / Apache combined or common format)
  * Anything else: generic error/denied/failed counting + attack-pattern grep
"""

from __future__ import annotations

import os
import re
from collections import Counter, defaultdict
from urllib.parse import unquote_plus

from ..findings import Finding, iter_files, rel, report

MAX_LINES = 2_000_000

FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+)")
SUDO = re.compile(r"sudo:\s+(\S+) : .*COMMAND=(.*)")
SUDO_FAIL = re.compile(r"sudo:.*(authentication failure|incorrect password attempts).*?(?:user=|ruser=)?(\S+)?")
NEW_USER = re.compile(r"useradd\[\d+\]: new user: name=(\S+?),")

ACCESS = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ?(\S*) ?[^"]*" (\d{3}) (\S+)(?: "([^"]*)" "([^"]*)")?')

ATTACKS = [
    ("SQL injection", "high", re.compile(r"(?i)(union(\s|/\*.*?\*/)+select|'\s*or\s*'?\d*'?\s*=\s*'?\d|\bor\s+1\s*=\s*1|sleep\(\d+\)|benchmark\(|information_schema|waitfor\s+delay|xp_cmdshell)")),
    ("XSS", "medium", re.compile(r"(?i)(<script|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=|alert\()")),
    ("Path traversal / LFI", "high", re.compile(r"(?i)(\.\./\.\./|\.\.%2f|/etc/passwd|/etc/shadow|c:\\windows|win\.ini|php://filter|/proc/self/environ)")),
    ("Command injection", "high", re.compile(r"(?i)(;|\||`|\$\()\s*(cat|wget|curl|bash|sh|nc|python|perl|id|whoami)\b")),
    ("Log4Shell (JNDI)", "critical", re.compile(r"(?i)\$\{(jndi|\$\{lower|env|::-j)")),
    ("SSRF / metadata access", "high", re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|file://|gopher://)")),
    ("Sensitive file probe", "low", re.compile(r"(?i)(/\.env\b|/\.git/|/wp-config\.php|/\.aws/|/id_rsa|/\.htpasswd|/config\.json|/backup\.(zip|sql|tar))")),
    ("Admin/CMS probe", "info", re.compile(r"(?i)(/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/administrator/|/manager/html|/actuator|/solr/|/boaform)")),
]
SCANNER_UA = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|ffuf|wpscan|nuclei|acunetix|nessus|openvas|hydra|python-requests|go-http-client|curl/|wget/|zmeu|censys)")


def _detect(path: str, sample: list[str]) -> str:
    joined = "\n".join(sample)
    if re.search(r"sshd\[\d+\]|sudo:|pam_unix|Accepted (password|publickey)|Failed password", joined):
        return "auth"
    if sum(1 for ln in sample if ACCESS.match(ln)) >= max(1, len(sample) // 3):
        return "access"
    return "generic"


def _auth(lines, loc: str) -> tuple[list[Finding], dict]:
    fails, inv_users, ok = Counter(), Counter(), []
    fail_users: dict[str, set] = defaultdict(set)
    sudo_cmds, sudo_fail, new_users = [], 0, []
    for line in lines:
        m = FAILED.search(line)
        if m:
            fails[m.group(2)] += 1
            fail_users[m.group(2)].add(m.group(1))
            continue
        m = INVALID.search(line)
        if m:
            inv_users[m.group(1)] += 1
            fails[m.group(2)] += 0
            continue
        m = ACCEPTED.search(line)
        if m:
            ok.append((m.group(1), m.group(2), m.group(3), line[:20]))
            continue
        m = SUDO.search(line)
        if m:
            sudo_cmds.append((m.group(1), m.group(2).strip()[:120]))
            continue
        if SUDO_FAIL.search(line):
            sudo_fail += 1
        m = NEW_USER.search(line)
        if m:
            new_users.append(m.group(1))
    f: list[Finding] = []
    for ip, n in fails.most_common(20):
        if n >= 10:
            f.append(Finding("high" if n >= 100 else "medium", f"SSH brute force from {ip}: {n} failed logins", loc,
                             f"usernames tried: {', '.join(sorted(fail_users[ip])[:8])}",
                             f"Block it (ufw deny from {ip}), install fail2ban, disable password auth.", "ssh-bruteforce", {"ip": ip}))
    for method, user, ip, when in ok:
        if fails.get(ip, 0) >= 5:
            f.append(Finding("critical", f"SUCCESSFUL login for '{user}' from {ip} after {fails[ip]} failures", loc,
                             f"{when} via {method}",
                             "Possible compromise: verify with the user, check `last`, running processes, new keys in ~/.ssh/authorized_keys, cron jobs; rotate credentials.",
                             "ssh-success-after-bruteforce", {"ip": ip, "user": user}))
        if user == "root":
            f.append(Finding("high", f"Direct root login from {ip}", loc, f"{when} via {method}", "Set PermitRootLogin no; use sudo.", "root-login"))
    if sudo_fail >= 3:
        f.append(Finding("medium", f"{sudo_fail} failed sudo attempts", loc, "", "Check who is trying to escalate privileges.", "sudo-fail"))
    sus = [c for c in sudo_cmds if re.search(r"(useradd|usermod|passwd|visudo|authorized_keys|chmod \+s|nc |ncat|curl .*\|.*sh|wget|/tmp/|base64 -d|iptables -F|setenforce 0|history -c)", c[1])]
    for user, cmd in sus[:20]:
        f.append(Finding("medium", f"Suspicious sudo command by {user}", loc, cmd, "Confirm this was an authorized admin action.", "sudo-suspicious"))
    for u in new_users:
        f.append(Finding("medium", f"New user account created: {u}", loc, "", "Confirm this account is expected.", "new-user"))
    stats = {"failed_logins": sum(fails.values()), "unique_attacking_ips": len([i for i, n in fails.items() if n]),
             "top_failed_ips": fails.most_common(10), "successful_logins": len(ok),
             "top_invalid_usernames": inv_users.most_common(10), "sudo_commands": len(sudo_cmds)}
    return f, stats


def _access(lines, loc: str) -> tuple[list[Finding], dict]:
    reqs, errors, notfound = Counter(), Counter(), Counter()
    attacks: dict[tuple[str, str], list] = defaultdict(list)
    sev_of = {name: sev for name, sev, _ in ATTACKS}
    scanners: Counter = Counter()
    status = Counter()
    total = 0
    for line in lines:
        m = ACCESS.match(line)
        if not m:
            continue
        total += 1
        ip, _, _, path, st, _, ref, ua = m.groups()
        reqs[ip] += 1
        status[st[0] + "xx"] += 1
        if st.startswith(("4", "5")):
            errors[ip] += 1
        if st == "404":
            notfound[ip] += 1
        target = unquote_plus(unquote_plus(path or "")) + " " + (ua or "")
        for name, _, rx in ATTACKS:
            if rx.search(target):
                attacks[(name, ip)].append((st, ((path or "") + (" [UA: " + ua + "]" if ua and rx.search(ua) else ""))[:180]))
        if ua and SCANNER_UA.search(ua):
            scanners[(ip, SCANNER_UA.search(ua).group(1).lower())] += 1
    f: list[Finding] = []
    for (name, ip), hits in sorted(attacks.items(), key=lambda kv: -len(kv[1]))[:40]:
        succeeded = [h for h in hits if h[0].startswith("2")]
        sev = sev_of[name]
        if succeeded and sev in ("high", "critical"):
            sev = "critical"
        f.append(Finding(sev, f"{name} attempts from {ip} ({len(hits)} requests{', ' + str(len(succeeded)) + ' got 2xx!' if succeeded else ''})",
                         loc, f"example: {hits[0][1]}",
                         "2xx responses to attack payloads need manual review of the app for that endpoint." if succeeded
                         else "Blocked/failed attempts; consider a WAF rule or rate limiting for this IP.", "web-attack", {"ip": ip}))
    for (ip, tool), n in scanners.most_common(15):
        f.append(Finding("low", f"Scanner/bot '{tool}' from {ip} ({n} requests)", loc, "", "Rate-limit or block known scanners.", "scanner", {"ip": ip}))
    for ip, n in notfound.most_common(10):
        if n >= 50:
            f.append(Finding("low", f"{ip} caused {n} 404s (directory brute-forcing?)", loc, "", "Rate-limit or block.", "404-flood", {"ip": ip}))
    stats = {"requests": total, "status_classes": dict(status), "top_ips": reqs.most_common(10), "top_error_ips": errors.most_common(10)}
    return f, stats


def _generic(lines, loc: str) -> tuple[list[Finding], dict]:
    kw = Counter()
    f: list[Finding] = []
    attack_hits: Counter = Counter()
    for line in lines:
        low = line.lower()
        for k in ("error", "fail", "denied", "unauthorized", "forbidden", "critical", "panic", "exception", "malware", "virus"):
            if k in low:
                kw[k] += 1
        for name, _, rx in ATTACKS[:6]:
            if rx.search(line):
                attack_hits[name] += 1
    for name, n in attack_hits.items():
        f.append(Finding("medium", f"{n} lines match {name} patterns", loc, "", "Review those lines and the affected component.", "generic-attack"))
    return f, {"keyword_counts": dict(kw)}


def analyze_logs(path: str) -> dict:
    """Analyze a log file (or folder of logs) for attacks and suspicious activity."""
    root = os.path.abspath(path)
    findings: list[Finding] = []
    per_file = {}
    files = list(iter_files(root)) if os.path.isdir(root) else [root]
    for fp in files[:50]:
        try:
            if fp.endswith(".gz"):
                import gzip
                fh = gzip.open(fp, "rt", encoding="utf-8", errors="replace")
            else:
                fh = open(fp, encoding="utf-8", errors="replace")
        except OSError as e:
            findings.append(Finding("info", "Cannot open log", fp, str(e)))
            continue
        with fh:
            lines = []
            for i, ln in enumerate(fh):
                if i >= MAX_LINES:
                    break
                lines.append(ln.rstrip("\n"))
        loc = rel(fp, root) if os.path.isdir(root) else os.path.basename(fp)
        kind = _detect(fp, lines[:200])
        fn = {"auth": _auth, "access": _access}.get(kind, _generic)
        ff, stats = fn(lines, loc)
        findings += ff
        per_file[loc] = {"type": kind, "lines": len(lines), **stats}
    return report("analyze_logs", root, findings, files=per_file,
                  note="Correlate IPs across files; check timestamps around any 'critical' finding first.")
