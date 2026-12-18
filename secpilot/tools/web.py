"""Check a website you own: TLS certificate/protocols, security headers,
cookie flags, HTTP->HTTPS redirect, and a few commonly exposed files.

Only runs against hosts listed in scope.yaml. Sends a handful of normal
GET requests - nothing intrusive.
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import urllib.error
import urllib.request
from http.client import HTTPResponse
from urllib.parse import urlparse

from ..findings import Finding, report
from ..http import UA, verified_context
from ..scope import host_of, require_in_scope

SEC_HEADERS = {
    "strict-transport-security": ("medium", "Missing HSTS header", 'Strict-Transport-Security: max-age=31536000; includeSubDomains'),
    "content-security-policy": ("medium", "Missing Content-Security-Policy", "Start with: default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'"),
    "x-content-type-options": ("low", "Missing X-Content-Type-Options", "X-Content-Type-Options: nosniff"),
    "referrer-policy": ("low", "Missing Referrer-Policy", "Referrer-Policy: strict-origin-when-cross-origin"),
    "permissions-policy": ("info", "Missing Permissions-Policy", "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
}
EXPOSED_PATHS = [
    ("/.git/HEAD", "ref:", "critical", "Git repository exposed (source code + history downloadable)"),
    ("/.env", "=", "critical", ".env file exposed (likely contains secrets)"),
    ("/.DS_Store", "Bud1", "low", ".DS_Store exposed (leaks file names)"),
    ("/server-status", "Apache Server Status", "medium", "Apache server-status exposed"),
    ("/phpinfo.php", "phpinfo()", "medium", "phpinfo() page exposed"),
    ("/.aws/credentials", "aws_access_key_id", "critical", "AWS credentials file exposed"),
]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _get(url: str, follow: bool = True, timeout: float = 15) -> tuple[int, dict, str, str]:
    handlers = [urllib.request.HTTPSHandler(context=verified_context())] + ([] if follow else [_NoRedirect()])
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        r: HTTPResponse = opener.open(req, timeout=timeout)
        body = r.read(4096).decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        hdrs["set-cookie"] = "\n".join(r.headers.get_all("Set-Cookie") or [])
        return r.status, hdrs, body, r.geturl()
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
        try:
            body = e.read(4096).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, hdrs, body, url


def _tls(host: str, port: int, legacy: bool = True) -> tuple[list[Finding], dict]:
    out, info = [], {}
    ctx = verified_context()
    try:
        with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert()
            info["protocol"] = ss.version()
            info["cipher"] = ss.cipher()[0] if ss.cipher() else None
            exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            days = (exp - dt.datetime.now(dt.timezone.utc)).days
            info["cert_expires"] = exp.date().isoformat()
            info["cert_issuer"] = dict(x[0] for x in cert.get("issuer", []))
            if days < 0:
                out.append(Finding("critical", "TLS certificate expired", f"{host}:{port}", f"expired {exp.date()}", "Renew the certificate (automate with certbot / ACME).", "tls-expired"))
            elif days < 21:
                out.append(Finding("high", f"TLS certificate expires in {days} days", f"{host}:{port}", f"{exp.date()}", "Renew now and automate renewal.", "tls-expiring"))
    except ssl.SSLCertVerificationError as e:
        out.append(Finding("high", "TLS certificate not trusted / hostname mismatch", f"{host}:{port}", str(e)[:200], "Install a valid certificate chain for this hostname.", "tls-invalid"))
        return out, info
    except (OSError, ssl.SSLError) as e:
        out.append(Finding("info", "TLS connection failed", f"{host}:{port}", str(e)[:200]))
        return out, info
    if not legacy:
        return out, info
    # Legacy protocol support (best effort - local OpenSSL may not allow testing it)
    for ver, name in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.minimum_version = ver
            c.maximum_version = ver
            try:
                c.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
            with socket.create_connection((host, port), timeout=8) as s, c.wrap_socket(s, server_hostname=host):
                out.append(Finding("medium", f"Server accepts deprecated {name}", f"{host}:{port}", "", "Disable TLS 1.0/1.1; allow only TLS 1.2 and 1.3.", "tls-legacy"))
        except (OSError, ssl.SSLError, ValueError):
            pass
    return out, info


def check_website(url: str, check_exposed_files: bool = True) -> dict:
    """TLS, security headers, cookies, redirects and exposed files for a site you own (scope.yaml)."""
    if "://" not in url:
        url = "https://" + url
    host = require_in_scope(url)
    return _check(url, host, check_exposed_files=check_exposed_files, legacy_tls=True, tool="check_website")


def check_website_public(url: str) -> dict:
    """Passive check of ANY public website: only what a normal browser visit sees.

    No scope needed because nothing is probed: one TLS handshake, one GET of the page,
    one plain-HTTP request to see the HTTPS redirect. No hidden-file probing, no legacy-TLS
    handshakes, no port checks. For those, the site must be in scope.yaml (check_website).
    """
    if "://" not in url:
        url = "https://" + url
    host = host_of(url)
    if not host:
        raise ValueError(f"Could not parse a host from {url!r}")
    return _check(url, host, check_exposed_files=False, legacy_tls=False, tool="check_website_public")


def _check(url: str, host: str, check_exposed_files: bool, legacy_tls: bool, tool: str) -> dict:
    p = urlparse(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    findings: list[Finding] = []
    meta: dict = {"mode": "full (in scope)" if tool == "check_website" else "public (passive, browser-level only)"}

    if p.scheme == "https":
        tf, tinfo = _tls(host, port, legacy=legacy_tls)
        findings += tf
        meta["tls"] = tinfo
        # HTTP -> HTTPS redirect
        try:
            st, hd, _, _ = _get(f"http://{host}/", follow=False, timeout=8)
            loc = hd.get("location", "")
            if st not in (301, 302, 307, 308) or not loc.startswith("https://"):
                findings.append(Finding("medium", "HTTP does not redirect to HTTPS", f"http://{host}/", f"status {st}", "Redirect all HTTP traffic to HTTPS with a 301.", "http-redirect"))
        except Exception:
            pass
    else:
        findings.append(Finding("high", "Site served over plain HTTP", url, "", "Serve over HTTPS (free certs via Let's Encrypt).", "no-https"))

    try:
        status, headers, body, final = _get(url)
    except Exception as e:
        findings.append(Finding("info", "Request failed", url, str(e)[:200]))
        return report(tool, url, findings, **meta)
    meta["status"] = status
    meta["final_url"] = final
    if status in (401, 403, 406, 429, 503):
        findings.append(Finding(
            "info", f"Site blocked or refused the check (HTTP {status})", url,
            "A firewall/CDN/bot-protection answered instead of the real site, so header and cookie results "
            "would describe the block page. They were skipped. The TLS certificate was still checked: any "
            "certificate problem is listed separately.",
            "If it's your site: allow-list this scanner in the CDN/WAF, or check headers in your own browser "
            "(DevTools > Network) or at securityheaders.com.", "blocked"))
        return report(tool, url, findings, **meta)

    for h, (sev, title, fix) in SEC_HEADERS.items():
        if h == "strict-transport-security" and p.scheme != "https":
            continue
        if h not in headers:
            findings.append(Finding(sev, title, url, "", fix, "hdr-" + h))
    csp = headers.get("content-security-policy", "")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        findings.append(Finding("medium", "Clickjacking protection missing", url, "No X-Frame-Options or CSP frame-ancestors.", "X-Frame-Options: DENY (or CSP frame-ancestors 'self')", "hdr-xfo"))
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp) and "nonce-" not in csp:
        findings.append(Finding("low", "CSP allows unsafe-inline/unsafe-eval", url, csp[:150], "Use nonces/hashes instead of unsafe-inline.", "csp-unsafe"))
    hsts = headers.get("strict-transport-security", "")
    if hsts and "max-age=" in hsts:
        try:
            if int(hsts.split("max-age=")[1].split(";")[0].strip()) < 15552000:
                findings.append(Finding("low", "HSTS max-age under 6 months", url, hsts, "max-age=31536000", "hsts-short"))
        except ValueError:
            pass
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        v = headers.get(h, "")
        if v and any(ch.isdigit() for ch in v):
            findings.append(Finding("low", f"Version disclosed in {h} header", url, f"{h}: {v}", "Hide version numbers (server_tokens off / remove X-Powered-By).", "info-leak"))
    if headers.get("access-control-allow-origin") == "*" and headers.get("access-control-allow-credentials", "").lower() == "true":
        findings.append(Finding("high", "CORS: wildcard origin with credentials", url, "", "Reflect only allow-listed origins.", "cors"))
    cookie_raw = headers.get("set-cookie", "")
    if cookie_raw:
        for ck in cookie_raw.split("\n"):
            name = ck.split("=")[0].strip()
            if not name:
                continue
            low = ck.lower()
            missing = [flag for flag, key in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if key not in low]
            if missing:
                findings.append(Finding("medium" if "HttpOnly" in missing or "Secure" in missing else "low",
                                        f"Cookie '{name}' missing {', '.join(missing)}", url, "", "Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax", "cookie-flags"))

    if check_exposed_files:
        base = f"{p.scheme}://{p.netloc}"
        for path, marker, sev, title in EXPOSED_PATHS:
            try:
                st, _, body, _ = _get(base + path, follow=False, timeout=8)
                if st == 200 and marker.lower() in body.lower():
                    findings.append(Finding(sev, title, base + path, "", "Block access to this path in the web server config and remove the file from the web root.", "exposed-file"))
            except Exception:
                continue
    if tool == "check_website_public":
        meta["note"] = ("Public mode: exposed-file probes, legacy TLS tests and port checks were skipped. "
                        "Run the full check only on sites you own or have written permission to test (add them to scope.yaml).")
    return report(tool, url, findings, **meta,
                  tip="For a full TLS grade use https://www.ssllabs.com/ssltest/ ; for app-level testing run OWASP ZAP baseline against staging.")
