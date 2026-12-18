"""Vulnerability intelligence lookup.

  * CVE-xxxx-xxxx  -> NVD (description, CVSS, CWE, references)
                      + CISA KEV (is it actively exploited?)
                      + FIRST EPSS (probability of exploitation in 30 days)
  * GHSA-/PYSEC-/GO-/RUSTSEC-... -> OSV.dev
  * free text      -> NVD keyword search (e.g. "nginx 1.18")
"""

from __future__ import annotations

from urllib.parse import quote

from ..http import cached_json, get_json

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss?cve={}"
OSV = "https://api.osv.dev/v1/vulns/{}"


def _cvss(metrics: dict) -> dict:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key, []) or []:
            d = m.get("cvssData", {})
            return {"version": d.get("version"), "score": d.get("baseScore"),
                    "severity": d.get("baseSeverity") or m.get("baseSeverity"), "vector": d.get("vectorString")}
    return {}


def _nvd_item(v: dict) -> dict:
    c = v["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", []) if d["value"].startswith("CWE")})
    return {"id": c["id"], "published": c.get("published", "")[:10], "description": desc[:1200],
            "cvss": _cvss(c.get("metrics", {})), "cwe": cwes,
            "references": [r["url"] for r in c.get("references", [])][:8]}


def lookup_vulnerability(query: str, max_results: int = 5) -> dict:
    """Look up a CVE/GHSA/OSV id, or keyword-search NVD."""
    q = query.strip()
    up = q.upper()
    out: dict = {"query": q}
    try:
        if up.startswith("CVE-"):
            data = get_json(f"{NVD}?cveId={quote(up)}", timeout=30)
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                return {**out, "error": "Not found in NVD (may be reserved/rejected or too new)."}
            item = _nvd_item(vulns[0])
            try:
                kev = cached_json("kev.json", KEV)
                hit = next((x for x in kev.get("vulnerabilities", []) if x.get("cveID") == up), None)
                item["cisa_kev"] = ({"actively_exploited": True, "date_added": hit.get("dateAdded"),
                                     "required_action": hit.get("requiredAction"),
                                     "ransomware_use": hit.get("knownRansomwareCampaignUse")}
                                    if hit else {"actively_exploited": False})
            except Exception as e:
                item["cisa_kev"] = {"error": str(e)[:120]}
            try:
                ep = get_json(EPSS.format(up), timeout=15).get("data", [])
                if ep:
                    item["epss"] = {"probability_30d": float(ep[0]["epss"]), "percentile": float(ep[0]["percentile"])}
            except Exception:
                pass
            item["nvd_url"] = f"https://nvd.nist.gov/vuln/detail/{up}"
            return {**out, "result": item}
        if any(up.startswith(p) for p in ("GHSA-", "PYSEC-", "GO-", "RUSTSEC-", "OSV-", "MAL-", "GSD-")):
            d = get_json(OSV.format(q), timeout=20)
            affected = [{"package": a.get("package", {}).get("name"), "ecosystem": a.get("package", {}).get("ecosystem"),
                         "fixed": [e["fixed"] for r in a.get("ranges", []) for e in r.get("events", []) if "fixed" in e]}
                        for a in d.get("affected", [])][:10]
            return {**out, "result": {"id": d.get("id"), "summary": d.get("summary"), "details": (d.get("details") or "")[:1200],
                                      "aliases": d.get("aliases"), "severity": d.get("severity"), "affected": affected,
                                      "url": f"https://osv.dev/vulnerability/{d.get('id')}"}}
        data = get_json(f"{NVD}?keywordSearch={quote(q)}&resultsPerPage={max(1, min(max_results, 20))}", timeout=30)
        items = [_nvd_item(v) for v in data.get("vulnerabilities", [])]
        items.sort(key=lambda x: x["published"], reverse=True)
        return {**out, "total_matches": data.get("totalResults"), "results": items[:max_results],
                "note": "Keyword search is fuzzy - confirm affected versions in each advisory."}
    except Exception as e:
        return {**out, "error": f"Lookup failed: {e}. Needs internet access to services.nvd.nist.gov / api.osv.dev."}
