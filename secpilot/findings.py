"""Common finding format shared by every tool."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Folders that are never worth scanning.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".idea", "vendor",
    "site-packages", ".next", ".nuxt", "coverage", ".terraform", "target",
}
MAX_FILE_BYTES = 2_000_000
# Never text: skipped by extension so scans don't read gigabytes of images/video (big speed-up on websites).
BINARY_EXTS = {
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".bmp", ".webp", ".tif", ".tiff", ".avif", ".heic", ".psd", ".ai", ".eps",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".m4v", ".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".zip", ".gz", ".tgz", ".rar", ".7z", ".bz2", ".xz", ".tar",
    ".exe", ".dll", ".so", ".dylib", ".class", ".jar", ".pyc", ".mo", ".db", ".sqlite", ".bin", ".iso", ".dmg",
}


@dataclass
class Finding:
    severity: str            # critical | high | medium | low | info
    title: str
    location: str = ""       # file:line, URL, host:port ...
    detail: str = ""
    fix: str = ""
    rule: str = ""           # rule id / CWE / CVE
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if not d["extra"]:
            d.pop("extra")
        return d


def report(tool: str, target: str, findings: Iterable[Finding], **meta: Any) -> dict[str, Any]:
    """Build the standard result dict every tool returns."""
    items = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    summary: dict[str, int] = {}
    for f in items:
        summary[f.severity] = summary.get(f.severity, 0) + 1
    return {
        "tool": tool,
        "target": target,
        "summary": summary or {"clean": 0},
        "findings": [f.to_dict() for f in items],
        **meta,
    }


def iter_files(root: str, exts: set[str] | None = None, names: set[str] | None = None):
    """Yield file paths under root, skipping vendored/build folders and huge files.

    exts  - lowercase extensions to include (e.g. {".py"}); None = all
    names - exact lowercase file names to include in addition to exts
    """
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            low = fn.lower()
            ext = os.path.splitext(low)[1]
            if exts is not None or names is not None:
                ok = (exts is not None and ext in exts) or (names is not None and low in names)
                if not ok:
                    continue
            elif ext in BINARY_EXTS:
                continue
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def read_text(path: str) -> str | None:
    """Read a text file; return None for binaries/unreadable files."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def rel(path: str, root: str) -> str:
    try:
        r = os.path.relpath(path, root if os.path.isdir(root) else os.path.dirname(root) or ".")
        return r.replace(os.sep, "/")
    except ValueError:
        return path
