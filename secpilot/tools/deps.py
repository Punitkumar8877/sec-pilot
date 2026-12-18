"""Check project dependencies against the OSV.dev vulnerability database.

Supports: requirements*.txt, Pipfile.lock, poetry.lock, package-lock.json,
package.json, go.mod, Cargo.lock, composer.lock, Gemfile.lock.
OSV aggregates GitHub Advisories, PyPA, RustSec, Go vulndb, NVD and more.
"""

from __future__ import annotations

import json
import os
import re
import time

try:
    import tomllib  # py3.11+
except ImportError:  # pragma: no cover
    tomllib = None

from ..findings import Finding, iter_files, read_text, rel, report
from ..http import get_json, post_json

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"

MANIFESTS = {"requirements.txt", "pipfile.lock", "poetry.lock", "package-lock.json", "package.json",
             "go.mod", "cargo.lock", "composer.lock", "gemfile.lock"}


def _parse(fp: str) -> tuple[str, list[tuple[str, str | None]]]:
    name = os.path.basename(fp).lower()
    text = read_text(fp) or ""
    pkgs: list[tuple[str, str | None]] = []
    if name.startswith("requirements") and name.endswith(".txt"):
        for ln in text.splitlines():
            ln = ln.split("#")[0].strip()
            if not ln or ln.startswith(("-", "git+", "http")):
                continue
            m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)\s*(==|>=|~=|<=|>|<)?\s*([A-Za-z0-9_.\-+]*)", ln)
            if m:
                pkg = re.sub(r"\[.*\]", "", m.group(1))
                pkgs.append((pkg, m.group(3) if m.group(2) == "==" else None))
        return "PyPI", pkgs
    if name == "pipfile.lock":
        d = json.loads(text or "{}")
        for sect in ("default", "develop"):
            for k, v in (d.get(sect) or {}).items():
                pkgs.append((k, (v.get("version") or "").lstrip("=") or None))
        return "PyPI", pkgs
    if name == "poetry.lock" and tomllib:
        d = tomllib.loads(text)
        return "PyPI", [(p["name"], p.get("version")) for p in d.get("package", [])]
    if name == "package-lock.json":
        d = json.loads(text or "{}")
        if "packages" in d:
            for k, v in d["packages"].items():
                if k and "node_modules/" in k and v.get("version"):
                    pkgs.append((k.split("node_modules/")[-1], v["version"]))
        else:
            def walk(deps):
                for k, v in (deps or {}).items():
                    pkgs.append((k, v.get("version")))
                    walk(v.get("dependencies"))
            walk(d.get("dependencies"))
        return "npm", pkgs
    if name == "package.json":
        d = json.loads(text or "{}")
        for sect in ("dependencies", "devDependencies"):
            for k, v in (d.get(sect) or {}).items():
                m = re.match(r"^[\^~=v]?(\d+\.\d+\.\d+[\w.\-]*)$", str(v).strip())
                pkgs.append((k, m.group(1) if m else None))
        return "npm", pkgs
    if name == "go.mod":
        for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", text, re.M):
            pkgs.append((m.group(1), m.group(2)))
        return "Go", pkgs
    if name == "cargo.lock" and tomllib:
        d = tomllib.loads(text)
        return "crates.io", [(p["name"], p.get("version")) for p in d.get("package", [])]
    if name == "composer.lock":
        d = json.loads(text or "{}")
        return "Packagist", [(p["name"], p.get("version", "").lstrip("v")) for p in d.get("packages", []) + d.get("packages-dev", [])]
    if name == "gemfile.lock":
        for m in re.finditer(r"^    ([a-zA-Z0-9_\-]+) \(([\d.]+)\)", text, re.M):
            pkgs.append((m.group(1), m.group(2)))
        return "RubyGems", pkgs
    return "", []


def _severity(v: dict) -> str:
    sev = (v.get("database_specific") or {}).get("severity", "")
    sev = str(sev).lower()
    if sev in ("critical", "high", "medium", "low"):
        return sev
    if sev == "moderate":
        return "medium"
    for s in v.get("severity") or []:
        score = s.get("score", "")
        m = re.search(r"CVSS:3\.\d/.*", score)
        if m:  # rough bucket from vector impact when no number is given
            return "high" if "/C:H" in score or "/I:H" in score else "medium"
    return "medium"


def _norm(name: str, eco: str = "") -> str:
    """Normalise a package name for comparison (PyPI treats -, _ and . as the same, case-insensitive)."""
    n = name.strip().lower()
    return re.sub(r"[-_.]+", "-", n) if eco in ("", "PyPI") else n


def _vkey(ver: str) -> tuple:
    """Sort key for version strings: numeric parts compare as numbers ('10.0' > '9.1').

    Pre-releases (1.0.0rc1, 2.0.0-beta) sort before the matching release.
    """
    v = ver.strip().lstrip("vV").split("+")[0]
    m = re.match(r"^(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return ((-1,), v)
    nums = tuple(int(x) for x in m.group(1).split("."))
    nums = nums + (0,) * (6 - len(nums))  # 1.2 == 1.2.0
    rest = m.group(2).lstrip(".-_")
    return (nums, (0, rest) if rest else (1, ""))


def _fixed(v: dict, pkg: str, eco: str = "") -> list[str]:
    """All 'fixed' versions OSV lists for this package, sorted by real version order."""
    out = set()
    want = _norm(pkg, eco)
    for a in v.get("affected", []):
        p = a.get("package", {})
        if _norm(p.get("name", ""), eco) != want:
            continue
        if eco and p.get("ecosystem") and p["ecosystem"].split(":")[0] != eco:
            continue
        for r in a.get("ranges", []):
            if r.get("type") == "GIT":  # commit hashes, not versions
                continue
            for e in r.get("events", []):
                if "fixed" in e:
                    out.add(e["fixed"])
    return sorted(out, key=_vkey)


def _best_fix(fixed: list[str], current: str | None) -> str | None:
    """Smallest fixed version above what's installed (stays on the same major line when possible)."""
    if not fixed:
        return None
    if current:
        above = [f for f in fixed if _vkey(f) > _vkey(current)]
        if above:
            return above[0]
    return fixed[-1]


def audit_dependencies(path: str = ".", max_details: int = 60) -> dict:
    """Find known-vulnerable packages in dependency manifests via OSV.dev."""
    root = os.path.abspath(path)
    findings: list[Finding] = []
    queries, origin = [], []
    manifests = []
    for fp in iter_files(root):
        base = os.path.basename(fp).lower()
        if base == "package.json" and os.path.exists(os.path.join(os.path.dirname(fp), "package-lock.json")):
            continue  # lockfile is more precise
        if not (base in MANIFESTS or (base.startswith("requirements") and base.endswith(".txt"))):
            continue
        try:
            eco, pkgs = _parse(fp)
        except Exception as e:  # malformed manifest
            findings.append(Finding("info", "Could not parse manifest", rel(fp, root), str(e)))
            continue
        if not eco:
            continue
        manifests.append(rel(fp, root))
        seen = set()
        for pkg, ver in pkgs:
            if (pkg, ver) in seen:
                continue
            seen.add((pkg, ver))
            if not ver:
                if base.startswith("requirements") or base == "package.json":
                    findings.append(Finding("low", f"Unpinned dependency: {pkg}", rel(fp, root),
                                            "Without an exact version (or lockfile) builds aren't reproducible and can silently pull a compromised release.",
                                            "Pin exact versions or commit a lockfile (pip-tools / poetry / package-lock.json).", "unpinned"))
                continue
            queries.append({"package": {"name": pkg, "ecosystem": eco}, "version": ver})
            origin.append((pkg, ver, eco, rel(fp, root)))

    vulns_found = 0
    errors = None
    upgrade_plan: list[str] = []
    if queries:
        try:
            results = []
            for i in range(0, len(queries), 900):
                results += post_json(OSV_BATCH, {"queries": queries[i:i + 900]}).get("results", [])
            plan: dict[tuple, dict] = {}  # (pkg, ver, eco) -> lowest version that fixes every advisory found
            details: dict[str, dict | None] = {}  # one lookup per advisory, even if it hits many manifests
            for (pkg, ver, eco, src), res in zip(origin, results):
                for v in res.get("vulns") or []:
                    vulns_found += 1
                    vid = v["id"]
                    if vid not in details and len(details) < max_details:
                        details[vid] = None
                        for attempt in range(2):  # one retry: OSV sometimes times out / rate-limits
                            try:
                                details[vid] = get_json(OSV_VULN.format(vid))
                                break
                            except Exception:
                                if attempt == 0:
                                    time.sleep(1.5)
                    d = details.get(vid)
                    summary, sev, fixed, aliases = "", "medium", [], []
                    if d:
                        summary = d.get("summary") or (d.get("details") or "")[:200]
                        sev, fixed, aliases = _severity(d), _fixed(d, pkg, eco), d.get("aliases", [])
                    best = _best_fix(fixed, ver)
                    p = plan.setdefault((pkg, ver, eco), {"advisories": 0, "target": None, "unknown": 0, "not_fetched": 0})
                    p["advisories"] += 1
                    if not d:
                        p["not_fetched"] += 1
                    elif not best:
                        p["unknown"] += 1
                    elif not p["target"] or _vkey(best) > _vkey(p["target"]):
                        p["target"] = best
                    if best:
                        fix = f"Upgrade {pkg} to {best} or later."
                        others = [f for f in fixed if f != best]
                        if others:
                            fix += f" (Fixed releases on other version lines: {', '.join(others)}.)"
                    elif d:
                        fix = (f"OSV lists no fixed version of {pkg} for this advisory: open the advisory link "
                               "to check for a workaround or a newer release, or replace the package.")
                    else:
                        fix = "Advisory details weren't fetched (lookup limit or OSV.dev error): open the advisory link, or re-run."
                    cves = [a for a in aliases if a.startswith("CVE-")]
                    findings.append(Finding(sev, f"{pkg}@{ver} ({eco}) - {vid}", src, summary, fix,
                                            vid + (f" / {', '.join(cves)}" if cves else ""),
                                            {"url": f"https://osv.dev/vulnerability/{vid}",
                                             **({"fixed_versions": fixed} if fixed else {})}))
            for (pkg, ver, eco), p in sorted(plan.items()):
                n, known = p["advisories"], p["advisories"] - p["unknown"] - p["not_fetched"]
                line = f"{pkg} ({eco}) {ver} -> "
                line += f"{p['target']} fixes {known} of {n} advisories" if p["target"] else f"no fix version found for its {n} advisories"
                notes = []
                if p["unknown"]:
                    notes.append(f"{p['unknown']} list no fixed version: check them")
                if p["not_fetched"]:
                    notes.append(f"{p['not_fetched']} couldn't be looked up: re-run")
                if notes:
                    line += f" ({'; '.join(notes)})"
                upgrade_plan.append(line)
        except Exception as e:
            errors = f"OSV lookup failed ({e}). Check internet access to api.osv.dev, or run `pip-audit` / `npm audit` locally."
    return report("audit_dependencies", root, findings, manifests=manifests,
                  packages_checked=len(queries), vulnerable_matches=vulns_found, error=errors,
                  **({"upgrade_plan": upgrade_plan} if upgrade_plan else {}))
