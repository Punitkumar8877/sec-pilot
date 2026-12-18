"""Tiny stdlib HTTP helper (no requests dependency)."""

from __future__ import annotations

import json
import os
import ssl
import time
import urllib.error
import urllib.request

UA = "secpilot/0.1 (+defensive security scanner)"
CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "secpilot")


def verified_context() -> ssl.SSLContext:
    """Certificate-verifying TLS context that also trusts the certifi (Mozilla) root bundle.

    Python on Windows only sees root certificates Windows has already downloaded, so valid
    sites can fail with "unable to get local issuer certificate". certifi fixes that.
    """
    ctx = ssl.create_default_context()
    try:
        import certifi
        ctx.load_verify_locations(certifi.where())
    except ImportError:
        pass
    bundle = os.environ.get("REQUESTS_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE")
    if bundle and os.path.exists(bundle):
        ctx.load_verify_locations(bundle)
    return ctx


_ctx = verified_context


def get_json(url: str, timeout: float = 20, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
        return json.loads(r.read().decode("utf-8"))


def post_json(url: str, body: dict, timeout: float = 30) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"User-Agent": UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as r:
        return json.loads(r.read().decode("utf-8"))


def cached_json(name: str, url: str, max_age_s: int = 86400, timeout: float = 60) -> dict:
    """Download JSON once a day into ~/.cache/secpilot."""
    os.makedirs(CACHE_DIR, exist_ok=True)
    path = os.path.join(CACHE_DIR, name)
    if os.path.exists(path) and time.time() - os.path.getmtime(path) < max_age_s:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    data = get_json(url, timeout=timeout)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return data


HTTPError = urllib.error.HTTPError
URLError = urllib.error.URLError
