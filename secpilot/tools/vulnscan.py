"""Network vulnerability scanner for systems you own.

    target (IP / hostname / CIDR / range)
      -> find open ports
      -> identify service + version (banner grabbing, safe protocol probes)
      -> match versions against known CVEs (built-in high-confidence rules + live NVD lookup)
      -> risk level + fix for every finding

Safety: every host must be inside scope.yaml. Probes are the same harmless requests a normal
client sends (read a banner, HEAD /, PING, "version"). Nothing is exploited, no brute force.
If nmap is installed, `use_nmap=True` uses `nmap -sV` for better service detection.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from ..findings import Finding, report
from ..http import CACHE_DIR, get_json
from ..scope import ScopeError, require_in_scope

# --------------------------------------------------------------------------- ports
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 993, 995,
                 1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5900, 5984, 6379, 6443,
                 8000, 8008, 8080, 8443, 8888, 9000, 9200, 10250, 11211, 27017]
DISCOVERY_PORTS = [22, 80, 443, 445, 3389, 8080, 21, 3306]
SERVICE_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
                 135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
                 587: "smtp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs",
                 2375: "docker", 2376: "docker-tls", 3000: "http", 3306: "mysql", 3389: "rdp", 5000: "http",
                 5432: "postgresql", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes",
                 8000: "http", 8008: "http", 8080: "http", 8443: "https", 8888: "http", 9000: "http",
                 9200: "elasticsearch", 10250: "kubelet", 11211: "memcached", 27017: "mongodb"}
HTTP_PORTS = {80, 3000, 5000, 8000, 8008, 8080, 8888, 9000}
TLS_PORTS = {443, 8443, 6443, 10250, 465, 993, 995, 2376}
TALK_FIRST = {21, 22, 23, 25, 110, 143, 587, 3306, 5900}

# Exposure findings that don't depend on a version
EXPOSURE = {
    23: ("critical", "Telnet enabled (plain-text remote shell)", "Disable telnet; use SSH with keys."),
    21: ("medium", "FTP enabled (credentials sent in plain text)", "Use SFTP/FTPS; disable FTP."),
    445: ("high", "SMB reachable", "Never expose SMB to the internet; restrict to the LAN/VPN and disable SMBv1."),
    139: ("high", "NetBIOS reachable", "Restrict to the LAN; block at the firewall."),
    135: ("high", "MS-RPC reachable", "Block at the firewall."),
    3389: ("high", "RDP reachable", "Put RDP behind a VPN / RD Gateway with MFA; enable NLA."),
    5900: ("high", "VNC reachable", "Tunnel VNC over SSH/VPN; set a strong password."),
    1433: ("high", "MSSQL reachable", "Restrict database ports to app servers / VPN."),
    1521: ("high", "Oracle DB reachable", "Restrict database ports to app servers / VPN."),
    3306: ("medium", "MySQL reachable", "Bind to 127.0.0.1 or restrict with the firewall."),
    5432: ("medium", "PostgreSQL reachable", "Bind to localhost / restrict pg_hba.conf and the firewall."),
    27017: ("high", "MongoDB reachable", "Bind to localhost, enable authentication, firewall it."),
    5984: ("high", "CouchDB reachable", "Restrict access and require authentication."),
    2049: ("medium", "NFS reachable", "Restrict exports to specific hosts."),
    111: ("medium", "rpcbind reachable", "Block port 111 externally."),
    10250: ("critical", "Kubelet API reachable", "Firewall the kubelet; enable authn/authz (anonymous-auth=false)."),
    6443: ("low", "Kubernetes API reachable", "Restrict API server access by source IP."),
}


# ------------------------------------------------------------------ version utils
def vt(v: str) -> tuple:
    """'7.2p2' -> (7,2,2) ; '1.0.1f' -> (1,0,1,6) ; '2.4.49' -> (2,4,49)."""
    nums = [int(x) for x in re.findall(r"\d+", v)]
    m = re.match(r"^\d+(?:\.\d+)*([a-z])$", v.strip())
    if m:  # OpenSSL-style letter suffix
        nums.append(ord(m.group(1)) - 96)
    return tuple(nums)


def between(v: str, lo: str | None, hi_excl: str | None) -> bool:
    t = vt(v)
    if not t:
        return False
    if lo and t < vt(lo):
        return False
    if hi_excl and t >= vt(hi_excl):
        return False
    return True


# ------------------------------------------------------------------ fingerprints
FINGERPRINTS = [
    # (regex on banner, product, version group)
    (r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", "openssh"),
    (r"SSH-[\d.]+-dropbear[_-]([\d.]+)", "dropbear"),
    (r"vsFTPd ([\d.]+)", "vsftpd"),
    (r"ProFTPD ([\d.]+\w*)", "proftpd"),
    (r"FileZilla Server(?: version)? ([\d.]+)", "filezilla_server"),
    (r"Pure-FTPd", "pure-ftpd"),
    (r"Exim ([\d.]+)", "exim"),
    (r"Postfix", "postfix"),
    (r"Apache/([\d.]+)", "apache"),
    (r"nginx/([\d.]+)", "nginx"),
    (r"Microsoft-IIS/([\d.]+)", "iis"),
    (r"lighttpd/([\d.]+)", "lighttpd"),
    (r"OpenSSL/([\d.]+[a-z]?)", "openssl"),
    (r"PHP/([\d.]+)", "php"),
    (r"Jetty\(?([\d.]+)", "jetty"),
    (r"Apache-Coyote|Tomcat/([\d.]+)", "tomcat"),
    (r"([\d.]+)-MariaDB", "mariadb"),
    (r"redis_version:([\d.]+)", "redis"),
    (r"VERSION ([\d.]+)", "memcached"),
]


def fingerprint(text: str) -> list[tuple[str, str]]:
    """Return [(product, version)] found in a banner / headers."""
    out = []
    for rx, product in FINGERPRINTS:
        m = re.search(rx, text)
        if m:
            ver = next((g for g in m.groups() if g), "") if m.groups() else ""
            if (product, ver) not in out:
                out.append((product, ver))
    return out


# --------------------------------------------- built-in high-confidence CVE rules
# (product, min_version_inclusive, max_version_exclusive, id, severity, cvss, title, fix, in_cisa_kev)
KNOWN_VULNS = [
    ("openssh", "8.5", "9.8", "CVE-2024-6387", "high", 8.1, "regreSSHion: unauthenticated RCE race condition in sshd (glibc Linux)", "Upgrade OpenSSH to 9.8p1+ (or set LoginGraceTime 0 as a temporary mitigation).", False),
    ("openssh", None, "4.4", "CVE-2024-6387", "high", 8.1, "regreSSHion (also affects OpenSSH < 4.4p1)", "Upgrade OpenSSH.", False),
    ("openssh", None, "9.6", "CVE-2023-48795", "medium", 5.9, "Terrapin attack (SSH prefix truncation)", "Upgrade to OpenSSH 9.6+ or disable chacha20-poly1305 and *-etm MACs.", False),
    ("openssh", None, "7.7", "CVE-2018-15473", "medium", 5.3, "Username enumeration", "Upgrade OpenSSH to 7.7+.", False),
    ("openssh", None, "7.4", "CVE-2016-10009", "high", 7.3, "Remote code execution via ssh-agent forwarding (outdated OpenSSH < 7.4)", "Upgrade OpenSSH; disable AllowAgentForwarding.", False),
    ("apache", "2.4.49", "2.4.50", "CVE-2021-41773", "critical", 9.8, "Path traversal / RCE in Apache 2.4.49 (actively exploited)", "Upgrade Apache httpd to the latest 2.4.x immediately.", True),
    ("apache", "2.4.49", "2.4.51", "CVE-2021-42013", "critical", 9.8, "Path traversal / RCE in Apache 2.4.49-2.4.50 (actively exploited)", "Upgrade Apache httpd to the latest 2.4.x immediately.", True),
    ("apache", "2.4.0", "2.4.52", "CVE-2021-44790", "critical", 9.8, "mod_lua buffer overflow", "Upgrade Apache httpd to 2.4.52+.", False),
    ("apache", "2.4.0", "2.4.56", "CVE-2023-25690", "critical", 9.8, "HTTP request smuggling with mod_proxy + RewriteRule", "Upgrade Apache httpd to 2.4.56+.", False),
    ("apache", "2.4.0", "2.4.60", "CVE-2024-38476", "critical", 9.8, "Backend response headers can cause info disclosure / SSRF / local script execution", "Upgrade Apache httpd to 2.4.60+.", False),
    ("apache", "2.0", "2.4", None, "high", None, "Apache httpd 2.2 or older is end-of-life (no security patches since 2017)", "Migrate to Apache 2.4.x (latest).", False),
    ("nginx", "0.6.18", "1.20.1", "CVE-2021-23017", "high", 7.7, "DNS resolver off-by-one (memory corruption) when `resolver` is used", "Upgrade nginx to 1.20.1+ / 1.21.0+.", False),
    ("nginx", None, "1.25.4", None, "low", None, "Outdated nginx release", "Upgrade to a supported nginx stable/mainline release.", False),
    ("vsftpd", "2.3.4", "2.3.5", "CVE-2011-2523", "critical", 9.8, "vsftpd 2.3.4 backdoor (smiley-face shell on port 6200)", "Remove this build immediately and reinstall vsftpd 3.0.5+ from a trusted source.", False),
    ("vsftpd", None, "3.0.3", "CVE-2015-1419", "medium", 5.0, "deny_file restriction bypass (outdated vsftpd)", "Upgrade vsftpd to 3.0.5+.", False),
    ("proftpd", "1.3.5", "1.3.5a", "CVE-2015-3306", "critical", 9.8, "mod_copy unauthenticated file copy -> RCE", "Upgrade ProFTPD; disable mod_copy.", True),
    ("proftpd", None, "1.3.7", "CVE-2019-12815", "critical", 9.8, "mod_copy arbitrary file copy (ProFTPD < 1.3.6b)", "Upgrade ProFTPD to 1.3.8+; disable mod_copy.", False),
    ("exim", "4.87", "4.92", "CVE-2019-10149", "critical", 9.8, "'Return of the WIZard' remote command execution (actively exploited)", "Upgrade Exim to the latest release.", True),
    ("exim", None, "4.96.1", "CVE-2023-42115", "critical", 9.8, "Out-of-bounds write in SMTP AUTH (unauthenticated RCE)", "Upgrade Exim to 4.96.1+.", False),
    ("openssl", "1.0.1", "1.0.1g", "CVE-2014-0160", "high", 7.5, "Heartbleed: server memory (keys, passwords) can be read remotely", "Upgrade OpenSSL, then REVOKE and re-issue TLS certificates and rotate secrets.", True),
    ("openssl", None, "1.1.1", None, "high", None, "OpenSSL 1.0.x is end-of-life (no security patches)", "Upgrade to OpenSSL 3.x.", False),
    ("openssl", "1.1.1", "3.0", None, "medium", None, "OpenSSL 1.1.1 is end-of-life since Sept 2023", "Upgrade to OpenSSL 3.x.", False),
    ("php", None, "8.2", None, "high", None, "PHP version is end-of-life (no security fixes)", "Upgrade to a supported PHP release (8.3+).", False),
    ("iis", "6.0", "6.1", "CVE-2017-7269", "critical", 9.8, "IIS 6.0 WebDAV buffer overflow (actively exploited); Windows 2003 is EOL", "Decommission Windows Server 2003 / IIS 6.0.", True),
    ("mariadb", None, "10.6", None, "medium", None, "MariaDB release series is end-of-life", "Upgrade to a supported LTS (10.6/10.11/11.4).", False),
    ("mysql", None, "8.0", None, "high", None, "MySQL 5.x is end-of-life (5.7 EOL Oct 2023)", "Upgrade to MySQL 8.4 LTS.", False),
    ("tomcat", None, "9.0", None, "high", None, "Apache Tomcat 8.x or older is end-of-life", "Upgrade to Tomcat 10.1/11.", False),
]

# product -> NVD CPE prefixes (vendor:product)
CPE = {"openssh": ["openbsd:openssh"], "apache": ["apache:http_server"], "nginx": ["f5:nginx", "nginx:nginx"],
       "vsftpd": ["beasts:vsftpd"], "proftpd": ["proftpd:proftpd"], "exim": ["exim:exim"],
       "openssl": ["openssl:openssl"], "php": ["php:php"], "iis": ["microsoft:internet_information_services"],
       "mysql": ["oracle:mysql"], "mariadb": ["mariadb:mariadb"], "lighttpd": ["lighttpd:lighttpd"],
       "redis": ["redis:redis"], "memcached": ["memcached:memcached"], "dropbear": ["dropbear_ssh_project:dropbear_ssh"],
       "tomcat": ["apache:tomcat"], "jetty": ["eclipse:jetty"]}


def known_vulns(product: str, version: str) -> list[dict]:
    out = []
    if not version:
        return out
    for prod, lo, hi, cid, sev, cvss, title, fix, kev in KNOWN_VULNS:
        if prod == product and between(version, lo, hi):
            out.append({"id": cid, "severity": sev, "cvss": cvss, "title": title, "fix": fix, "kev": kev, "source": "builtin"})
    return out


def _cvss_sev(score: float | None) -> str:
    if score is None:
        return "medium"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def nvd_vulns(product: str, version: str, limit: int = 15) -> list[dict]:
    """Live NVD lookup by CPE (cached for a day). Set NVD_API_KEY for faster rate limits."""
    if product not in CPE or not version:
        return []
    os.makedirs(CACHE_DIR, exist_ok=True)
    key = os.environ.get("NVD_API_KEY")
    out: dict[str, dict] = {}
    for prefix in CPE[product]:
        vparts = re.match(r"^([\d.]+)(?:p(\d+))?([a-z]?)$", version)
        ver, upd = version, "*"
        if product == "openssh" and vparts:
            ver, upd = vparts.group(1), (f"p{vparts.group(2)}" if vparts.group(2) else "*")
        cpe = f"cpe:2.3:a:{prefix}:{ver}:{upd}:*:*:*:*:*:*"
        cache = os.path.join(CACHE_DIR, "nvd_" + re.sub(r"[^\w.]+", "_", cpe) + ".json")
        try:
            if os.path.exists(cache) and time.time() - os.path.getmtime(cache) < 86400:
                with open(cache, encoding="utf-8") as fh:
                    data = json.load(fh)
            else:
                url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString={quote(cpe)}&resultsPerPage=200&noRejected"
                data = get_json(url, timeout=30, headers={"apiKey": key} if key else None)
                with open(cache, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                time.sleep(0.7 if key else 6.5)  # NVD public rate limit: 5 requests / 30 s
        except Exception:
            continue
        for v in data.get("vulnerabilities", []):
            c = v["cve"]
            metrics = c.get("metrics", {})
            score = None
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(k):
                    score = metrics[k][0]["cvssData"].get("baseScore")
                    break
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            out[c["id"]] = {"id": c["id"], "severity": _cvss_sev(score), "cvss": score, "title": desc[:160],
                            "fix": f"Upgrade {product} to a version not affected by {c['id']} (see NVD).",
                            "kev": bool(c.get("cisaExploitAdd")), "source": "nvd"}
    items = sorted(out.values(), key=lambda x: (-(x["cvss"] or 0)))
    return items[:limit]


# -------------------------------------------------------------------- probing
def _recv(s: socket.socket, n: int = 4096, timeout: float = 2.5) -> bytes:
    s.settimeout(timeout)
    data = b""
    try:
        while len(data) < n:
            chunk = s.recv(n - len(data))
            if not chunk:
                break
            data += chunk
            if len(data) > 32 and data.endswith((b"\n", b"\r\n")) and not data.startswith(b"HTTP"):
                break
    except (socket.timeout, OSError):
        pass
    return data


def _txt(b: bytes) -> str:
    return b.decode("utf-8", "replace")


def _tls_info(host: str, port: int, timeout: float) -> dict:
    info: dict = {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            info["tls_version"] = ss.version()
    except Exception:
        return info
    legacy = []
    for ver, name in ((ssl.TLSVersion.TLSv1, "TLSv1.0"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.minimum_version = c.maximum_version = ver
            try:
                c.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with socket.create_connection((host, port), timeout=timeout) as s, c.wrap_socket(s, server_hostname=host):
                legacy.append(name)
        except Exception:
            pass
    info["legacy_tls"] = legacy
    try:  # certificate validity (verified)
        from ..http import verified_context
        ctx = verified_context()
        with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host):
            info["cert_valid"] = True
    except ssl.SSLCertVerificationError as e:
        info["cert_valid"] = False
        info["cert_error"] = str(e.verify_message if hasattr(e, "verify_message") else e)[:120]
    except Exception:
        pass
    return info


def _http(host: str, port: int, use_tls: bool, timeout: float, path: str = "/", method: str = "HEAD") -> str:
    raw = socket.create_connection((host, port), timeout=timeout)
    s = raw
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
    try:
        s.sendall(f"{method} {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: secpilot-vulnscan\r\nConnection: close\r\n\r\n".encode())
        return _txt(_recv(s, 16384, timeout))
    finally:
        s.close()


def probe(host: str, port: int, timeout: float = 3.0) -> dict:
    """Identify what runs on an open port. Returns {service, banner, products, extra}."""
    res = {"port": port, "service": SERVICE_NAMES.get(port, "unknown"), "banner": "", "products": [], "extra": {}}
    try:
        if port in TLS_PORTS or port in (443, 8443):
            res["extra"].update(_tls_info(host, port, timeout))
            if port in (443, 8443, 6443, 10250):
                text = _http(host, port, True, timeout)
                res["banner"] = "\n".join(ln for ln in text.splitlines() if ln.lower().startswith(("http/", "server:", "x-powered-by:")))
        elif port in HTTP_PORTS:
            text = _http(host, port, False, timeout)
            res["banner"] = "\n".join(ln for ln in text.splitlines() if ln.lower().startswith(("http/", "server:", "x-powered-by:")))
        elif port == 6379:
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.sendall(b"PING\r\n")
                pong = _txt(_recv(s, 256, timeout))
                res["extra"]["redis_auth_required"] = "NOAUTH" in pong.upper() or "DENIED" in pong.upper()
                if pong.startswith("+PONG"):
                    s.sendall(b"INFO server\r\n")
                    res["banner"] = _txt(_recv(s, 4096, timeout))
        elif port == 11211:
            with socket.create_connection((host, port), timeout=timeout) as s:
                s.sendall(b"version\r\n")
                res["banner"] = _txt(_recv(s, 256, timeout))
        elif port in (9200, 2375, 5984):
            text = _http(host, port, False, timeout, "/version" if port == 2375 else "/", "GET")
            res["banner"] = text[:1500]
            body = text.split("\r\n\r\n", 1)[-1]
            res["extra"]["unauthenticated"] = text.startswith("HTTP/1.") and " 200 " in text.split("\r\n")[0]
            try:
                j = json.loads(body)
                ver = (j.get("version") or {}).get("number") if isinstance(j.get("version"), dict) else j.get("Version") or j.get("version")
                if ver:
                    res["products"].append(({9200: "elasticsearch", 2375: "docker", 5984: "couchdb"}[port], str(ver)))
            except Exception:
                pass
        elif port == 3306:
            with socket.create_connection((host, port), timeout=timeout) as s:
                pkt = _recv(s, 512, timeout)
                if len(pkt) > 6 and pkt[4] == 10:  # protocol v10 handshake
                    ver = pkt[5:pkt.index(b"\x00", 5)].decode("ascii", "replace")
                    res["banner"] = f"MySQL handshake: {ver}"
                    if "MariaDB" not in ver:
                        res["products"].append(("mysql", re.match(r"[\d.]+", ver).group(0) if re.match(r"[\d.]+", ver) else ver))
        else:
            with socket.create_connection((host, port), timeout=timeout) as s:
                b = _recv(s, 2048, 3.0 if port in TALK_FIRST else 1.5)
                if not b and port not in TALK_FIRST:  # silent service: try HTTP
                    s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                    b = _recv(s, 4096, timeout)
                if len(b) > 6 and b[4] == 10 and b"\x00" in b[5:60]:  # MySQL/MariaDB handshake on any port
                    ver = b[5:b.index(b"\x00", 5)].decode("ascii", "replace")
                    res["banner"], res["service"] = f"MySQL handshake: {ver}", "mysql"
                    mv = re.match(r"[\d.]+", ver)
                    if "MariaDB" not in ver and mv:
                        res["products"].append(("mysql", mv.group(0)))
                else:
                    res["banner"] = _txt(b)[:1500]
                if res["banner"].startswith("220") and "FTP" in res["banner"].upper():
                    res["service"] = "ftp"
                    res["extra"]["anonymous_ftp"] = _ftp_anon(host, port, timeout)
    except Exception as e:
        res["extra"]["probe_error"] = str(e)[:100]
    banner = res["banner"]
    if res["service"] == "unknown" or res["service"] == "http":
        if banner.startswith("SSH-"):
            res["service"] = "ssh"
        elif banner.startswith("HTTP/"):
            res["service"] = "http"
        elif banner.startswith("220") and "FTP" in banner.upper():
            res["service"] = "ftp"
    res["products"] += [p for p in fingerprint(banner) if p not in res["products"]]
    return res


def _ftp_anon(host: str, port: int, timeout: float) -> bool:
    """Standard check (like nmap ftp-anon): does anonymous login succeed? Logs out immediately."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            _recv(s, 1024, timeout)
            s.sendall(b"USER anonymous\r\n")
            r = _txt(_recv(s, 512, timeout))
            if r.startswith("230"):
                ok = True
            elif r.startswith("331"):
                s.sendall(b"PASS secpilot@example.com\r\n")
                ok = _txt(_recv(s, 512, timeout)).startswith("230")
            else:
                ok = False
            s.sendall(b"QUIT\r\n")
            return ok
    except Exception:
        return False


def _open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _nmap(host: str, ports: list[int]) -> list[dict] | None:
    exe = shutil.which("nmap")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "-sT", "-sV", "--version-light", "-Pn", "-oX", "-", "-p", ",".join(map(str, ports)), host],
                           capture_output=True, text=True, timeout=900)
        root = ET.fromstring(p.stdout)
    except Exception:
        return None
    out = []
    for port in root.iter("port"):
        st = port.find("state")
        if st is None or st.get("state") != "open":
            continue
        svc = port.find("service")
        name = svc.get("name", "unknown") if svc is not None else "unknown"
        prod = (svc.get("product", "") if svc is not None else "")
        ver = (svc.get("version", "") if svc is not None else "")
        out.append({"port": int(port.get("portid")), "service": name, "banner": f"{prod} {ver}".strip(),
                    "nmap_product": prod, "nmap_version": ver})
    return out


NMAP_PRODUCT = {"openssh": "openssh", "apache httpd": "apache", "nginx": "nginx", "vsftpd": "vsftpd", "proftpd": "proftpd",
                "exim smtpd": "exim", "microsoft iis httpd": "iis", "mysql": "mysql", "mariadb": "mariadb",
                "lighttpd": "lighttpd", "redis key-value store": "redis", "memcached": "memcached", "dropbear sshd": "dropbear",
                "apache tomcat": "tomcat", "jetty": "jetty"}


# -------------------------------------------------------------------- targets
def expand_targets(target: str, max_hosts: int = 256) -> list[str]:
    target = target.strip()
    if "://" in target:
        target = target.split("://", 1)[1].split("/")[0]
    m = re.match(r"^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$", target)  # 192.168.1.10-50
    if m:
        hosts = [f"{m.group(1)}{i}" for i in range(int(m.group(2)), int(m.group(3)) + 1)]
    elif "/" in target:
        net = ipaddress.ip_network(target, strict=False)
        hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    else:
        hosts = [target]
    if len(hosts) > max_hosts:
        raise ValueError(f"{len(hosts)} hosts requested; limit is {max_hosts}. Scan a smaller range.")
    for h in hosts:
        require_in_scope(h)
    return hosts


# ------------------------------------------------------------------- main scan
def _findings_for(host: str, svc: dict, nvd: bool) -> list[Finding]:
    f: list[Finding] = []
    port, name = svc["port"], svc["service"]
    loc = f"{host}:{port}/tcp"
    label = f"{name}" + (f" ({', '.join(p + ' ' + v for p, v in svc['products'])})" if svc["products"] else "")
    ex = svc.get("extra", {})
    exp_key = port if port in EXPOSURE else {"ftp": 21, "telnet": 23, "mysql": 3306}.get(name)
    if exp_key in EXPOSURE:
        sev, title, fix = EXPOSURE[exp_key]
        f.append(Finding(sev, title, loc, label, fix, "exposure", {"service": name}))
    if port == 6379:
        if ex.get("redis_auth_required") is False:
            f.append(Finding("critical", "Redis without authentication", loc, label, "Set requirepass/ACLs, bind 127.0.0.1, enable protected-mode.", "redis-noauth", {"service": name}))
        else:
            f.append(Finding("medium", "Redis reachable", loc, label, "Bind to localhost / firewall it.", "exposure", {"service": name}))
    if port in (9200, 2375, 5984) and ex.get("unauthenticated"):
        what, fix = {9200: ("Elasticsearch", "Enable xpack.security (auth + TLS), bind to a private interface and firewall port 9200."),
                     2375: ("Docker Engine API", "Anyone can run containers as root on this host. Remove the tcp:// listener (use the unix socket) or require TLS client certs on 2376."),
                     5984: ("CouchDB", "Require authentication (no admin party), bind to localhost and firewall port 5984.")}[port]
        f.append(Finding("critical", f"{what} answers without authentication", loc, label, fix, "unauth-api", {"service": name}))
    if port == 11211:
        f.append(Finding("high", "Memcached reachable (no auth, DDoS amplification)", loc, label, "Bind to 127.0.0.1 and disable UDP (-U 0).", "exposure", {"service": name}))
    if ex.get("anonymous_ftp"):
        f.append(Finding("high", "Anonymous FTP login allowed", loc, label, "Set anonymous_enable=NO (vsftpd) unless intentionally public & read-only.", "ftp-anon", {"service": name}))
    for v in ex.get("legacy_tls", []):
        f.append(Finding("medium", f"{v} enabled (deprecated protocol)", loc, label, "Allow only TLS 1.2 and 1.3.", "tls-legacy", {"service": name}))
    if ex.get("cert_valid") is False:
        f.append(Finding("medium", "TLS certificate not trusted (self-signed/expired/mismatch)", loc, ex.get("cert_error", ""), "Install a valid certificate (e.g. Let's Encrypt).", "tls-cert", {"service": name}))
    for product, version in svc["products"]:
        vulns = known_vulns(product, version)
        if nvd:
            seen = {v["id"] for v in vulns if v["id"]}
            vulns += [v for v in nvd_vulns(product, version) if v["id"] not in seen]
        for v in vulns:
            title = f"{product} {version}: {v['id'] + ' - ' if v['id'] else ''}{v['title']}"
            f.append(Finding(v["severity"], title[:220], loc, f"service {name}" + (f", CVSS {v['cvss']}" if v["cvss"] else "") + (", CISA KEV: actively exploited" if v["kev"] else ""),
                             v["fix"], v["id"] or "eol",
                             {"service": name, "product": product, "version": version, "cvss": v["cvss"], "kev": v["kev"], "source": v["source"],
                              **({"url": f"https://nvd.nist.gov/vuln/detail/{v['id']}"} if v["id"] else {})}))
    if not svc["products"] and svc.get("banner") and re.search(r"\d+\.\d+", svc["banner"]):
        f.append(Finding("info", "Service shows a version banner (not auto-matched)", loc, svc["banner"].splitlines()[0][:150],
                         "Look this version up with `secpilot cve \"<product> <version>\"`; hide version banners where possible.", "banner", {"service": name}))
    return f


def scan_vulnerabilities(target: str, ports: list[int] | None = None, nvd: bool = True, use_nmap: bool = False,
                         timeout: float = 1.5, max_hosts: int = 256) -> dict:
    """Scan an authorized IP / hostname / CIDR / range for open services and known vulnerabilities."""
    hosts = expand_targets(target, max_hosts)
    plist = sorted(set(ports or DEFAULT_PORTS))[:1000]
    started = time.time()

    live = hosts
    if len(hosts) > 1:  # quick discovery so we don't full-scan empty addresses
        with ThreadPoolExecutor(max_workers=64) as ex:
            alive = list(ex.map(lambda h: any(_open(h, p, 0.8) for p in DISCOVERY_PORTS if p in plist or not ports), hosts))
        live = [h for h, a in zip(hosts, alive) if a]

    findings: list[Finding] = []
    inventory: list[dict] = []
    for host in live:
        services = None
        if use_nmap:
            nm = _nmap(host, plist)
            if nm is not None:
                services = []
                for s in nm:
                    prod = NMAP_PRODUCT.get(s["nmap_product"].lower(), "")
                    ver = re.match(r"[\d.]+[a-z0-9]*", s["nmap_version"].replace(" ", ""))
                    res = probe(host, s["port"], timeout * 2)  # still run safe probes for auth/TLS checks
                    res["service"] = s["service"] if res["service"] == "unknown" else res["service"]
                    if prod and ver and (prod, ver.group(0)) not in res["products"]:
                        res["products"].append((prod, ver.group(0)))
                    services.append(res)
        if services is None:
            with ThreadPoolExecutor(max_workers=48) as ex:
                open_ports = [p for p, ok in zip(plist, ex.map(lambda p: _open(host, p, timeout), plist)) if ok]
            with ThreadPoolExecutor(max_workers=16) as ex:
                services = list(ex.map(lambda p: probe(host, p, max(timeout * 2, 3.0)), open_ports))
        for s in services:
            sf = _findings_for(host, s, nvd)
            findings += sf
            worst = min((x.severity for x in sf), key=lambda sv: ["critical", "high", "medium", "low", "info"].index(sv), default="ok")
            inventory.append({"host": host, "port": s["port"], "service": s["service"],
                              "product": ", ".join(f"{p} {v}".strip() for p, v in s["products"]) or "",
                              "banner": (s.get("banner") or "").splitlines()[0][:120] if s.get("banner") else "",
                              "risk": worst, "issues": len(sf)})
    return report("scan_vulnerabilities", target, findings,
                  hosts_scanned=len(hosts), hosts_up=len(live), ports_per_host=len(plist),
                  services=inventory, duration_s=round(time.time() - started, 1),
                  engine="nmap -sV + safe probes" if use_nmap and shutil.which("nmap") else "socket probes",
                  cve_sources=["built-in rules"] + (["NVD (live)"] if nvd else []),
                  note="Version-based matches: distro backports (e.g. Ubuntu 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.10') may already "
                       "contain the fix - confirm with the OS package changelog before panicking.")
