"""Export any SecPilot result to JSON, CSV, HTML (dashboard-style) or PDF."""

from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
import os

SEV = ["critical", "high", "medium", "low", "info"]
COLOR = {"critical": "#dc2626", "high": "#f97316", "medium": "#eab308", "low": "#22c55e", "info": "#64748b", "ok": "#22c55e"}


def _results(data) -> list[dict]:
    return data if isinstance(data, list) else [data]


def _counts(results: list[dict]) -> dict:
    c = {s: 0 for s in SEV}
    for r in results:
        for f in r.get("findings", []):
            c[f["severity"]] = c.get(f["severity"], 0) + 1
    return c


def to_json(data) -> str:
    return json.dumps(data, indent=2, default=str)


def to_csv(data) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["tool", "target", "severity", "title", "location", "service", "product", "version", "cvss", "id", "fix", "detail"])
    for r in _results(data):
        for f in r.get("findings", []):
            ex = f.get("extra", {})
            w.writerow([r.get("tool"), r.get("target"), f["severity"], f["title"], f.get("location", ""), ex.get("service", ""),
                        ex.get("product", ""), ex.get("version", ""), ex.get("cvss", ""), f.get("rule", ""), f.get("fix", ""), f.get("detail", "")])
    return buf.getvalue()


def _donut(c: dict) -> str:
    total = sum(c.values()) or 1
    stops, acc = [], 0.0
    for s in SEV:
        if c[s]:
            stops.append(f"{COLOR[s]} {acc / total * 360:.1f}deg {(acc + c[s]) / total * 360:.1f}deg")
            acc += c[s]
    grad = ", ".join(stops) or "#334155 0deg 360deg"
    return f'<div class="donut" style="background:conic-gradient({grad})"><div><b>{sum(c.values())}</b><span>findings</span></div></div>'


def to_html(data, title: str = "SecPilot Security Report") -> str:
    results = _results(data)
    c = _counts(results)
    e = html.escape
    legend = "".join(f'<li><i style="background:{COLOR[s]}"></i>{s.title()}<b>{c[s]}</b></li>' for s in SEV)
    sections = []
    for r in results:
        rows = []
        for f in r.get("findings", []):
            ex = f.get("extra", {})
            link = f' <a href="{e(ex["url"])}" target="_blank">↗</a>' if ex.get("url") else ""
            kev = ' <span class="kev">EXPLOITED</span>' if ex.get("kev") else ""
            rows.append(f'<tr><td><span class="sev" style="background:{COLOR.get(f["severity"], "#64748b")}">{e(f["severity"].upper())}</span></td>'
                        f'<td class="mono">{e(f.get("location", ""))}</td><td><b>{e(f["title"])}</b>{kev}<div class="dim">{e(f.get("detail", ""))}</div></td>'
                        f'<td class="mono">{e(str(f.get("rule", "")))}{link}</td><td>{e(f.get("fix", ""))}</td></tr>')
        svc = ""
        if r.get("services"):
            srows = "".join(f'<tr><td class="mono">{e(s["host"])}</td><td class="mono">{s["port"]}/tcp</td><td>{e(s["service"])}</td>'
                            f'<td>{e(s.get("product") or s.get("banner", ""))}</td><td><span class="sev" style="background:{COLOR.get(s["risk"], "#64748b")}">{e(s["risk"].upper())}</span></td></tr>'
                            for s in r["services"])
            svc = f'<h3>Discovered services</h3><table><tr><th>Host</th><th>Port</th><th>Service</th><th>Product / version</th><th>Risk</th></tr>{srows}</table>'
        meta = " · ".join(f"{k.replace('_', ' ')}: {e(str(v))}" for k, v in r.items()
                          if k in ("hosts_scanned", "hosts_up", "ports_per_host", "duration_s", "engine", "files_scanned"))
        sections.append(f'<section><h2>{e(r.get("tool", ""))} <span class="dim">— {e(str(r.get("target", "")))}</span></h2>'
                        f'<p class="dim">{meta}</p>{svc}<h3>Findings</h3>'
                        f'<table><tr><th>Severity</th><th>Where</th><th>Issue</th><th>ID</th><th>Fix</th></tr>{"".join(rows) or "<tr><td colspan=5>No findings 🎉</td></tr>"}</table>'
                        f'{"<p class=dim>" + e(r["note"]) + "</p>" if r.get("note") else ""}</section>')
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{e(title)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
:root{{color-scheme:dark}}body{{margin:0;font:14px/1.5 system-ui,Segoe UI,sans-serif;background:#0b1220;color:#e2e8f0}}
header{{padding:28px 32px;background:linear-gradient(120deg,#0f2a4a,#0b1220);border-bottom:1px solid #1e3a5f;display:flex;gap:32px;align-items:center;flex-wrap:wrap}}
h1{{margin:0;font-size:26px}}h1 span{{color:#38bdf8}}.dim{{color:#94a3b8;font-size:12.5px}}
.donut{{width:130px;height:130px;border-radius:50%;display:grid;place-items:center}}.donut div{{width:84px;height:84px;border-radius:50%;background:#0b1220;display:grid;place-items:center;text-align:center}}
.donut b{{font-size:26px;display:block;line-height:1}}.donut span{{font-size:11px;color:#94a3b8}}
ul.legend{{list-style:none;padding:0;margin:0;display:grid;gap:4px}}ul.legend li{{display:flex;gap:8px;align-items:center;min-width:140px}}ul.legend i{{width:12px;height:12px;border-radius:3px}}ul.legend b{{margin-left:auto}}
main{{padding:8px 32px 40px}}section{{margin-top:24px}}h2{{font-size:18px;border-bottom:1px solid #1e293b;padding-bottom:6px}}h3{{font-size:14px;color:#38bdf8;margin:18px 0 6px}}
table{{width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #1e293b;border-radius:8px;overflow:hidden}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #1e293b;vertical-align:top}}th{{background:#111c33;font-size:12px;color:#94a3b8;text-transform:uppercase;letter-spacing:.04em}}
.sev{{color:#fff;font-weight:700;font-size:11px;padding:2px 7px;border-radius:4px;white-space:nowrap}}.mono{{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;white-space:nowrap}}
.kev{{background:#7f1d1d;color:#fecaca;font-size:10px;padding:1px 5px;border-radius:3px;margin-left:6px}}a{{color:#38bdf8}}
@media print{{body{{background:#fff;color:#000}}header{{background:#fff}}table{{background:#fff}}.donut div{{background:#fff}}}}
</style></head><body><header><div><h1>🛡️ Sec<span>Pilot</span> report</h1>
<div class="dim">{e(title)} · generated {dt.datetime.now():%Y-%m-%d %H:%M} · for authorized use only</div></div>
{_donut(c)}<ul class="legend">{legend}</ul></header><main>{"".join(sections)}</main></body></html>"""


def to_pdf(data, path: str, title: str = "SecPilot Security Report") -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as e:
        raise RuntimeError("PDF export needs reportlab: pip install reportlab  (or export HTML and use the browser's Print → PDF)") from e
    results = _results(data)
    c = _counts(results)
    ss = getSampleStyleSheet()
    small = ss["BodyText"].clone("small", fontSize=7.5, leading=9.5)
    esc = html.escape
    doc = SimpleDocTemplate(path, pagesize=landscape(A4), leftMargin=28, rightMargin=28, topMargin=28, bottomMargin=28, title=title)
    story = [Paragraph(f"SecPilot - {esc(title)}", ss["Title"]),
             Paragraph(f"Generated {dt.datetime.now():%Y-%m-%d %H:%M} · " + " · ".join(f"{s.title()}: {c[s]}" for s in SEV), ss["BodyText"]),
             Spacer(1, 10)]
    for r in results:
        story.append(Paragraph(f"{esc(r.get('tool', ''))} — {esc(str(r.get('target', '')))}", ss["Heading2"]))
        if r.get("services"):
            rows = [["Host", "Port", "Service", "Product / version", "Risk"]] + [
                [s["host"], f'{s["port"]}/tcp', s["service"], Paragraph(esc(s.get("product") or s.get("banner", "")), small), s["risk"].upper()]
                for s in r["services"]]
            t = Table(rows, colWidths=[90, 55, 80, 380, 60], repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2a4a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                                   ("FONTSIZE", (0, 0), (-1, -1), 8), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey)]))
            story += [t, Spacer(1, 8)]
        rows = [["Severity", "Where", "Issue", "ID", "Fix"]]
        styles = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f2a4a")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("FONTSIZE", (0, 0), (-1, -1), 8), ("GRID", (0, 0), (-1, -1), 0.3, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]
        for i, f in enumerate(r.get("findings", []), 1):
            rows.append([f["severity"].upper(), Paragraph(esc(f.get("location", "")), small),
                         Paragraph(f"<b>{esc(f['title'])}</b><br/>{esc(f.get('detail', ''))}", small),
                         Paragraph(esc(str(f.get("rule", ""))), small), Paragraph(esc(f.get("fix", "")), small)])
            styles.append(("BACKGROUND", (0, i), (0, i), colors.HexColor(COLOR.get(f["severity"], "#64748b"))))
            styles.append(("TEXTCOLOR", (0, i), (0, i), colors.white))
        t = Table(rows, colWidths=[58, 110, 300, 90, 225], repeatRows=1)
        t.setStyle(TableStyle(styles))
        story += [t, Spacer(1, 14)]
    doc.build(story)


def export(data, path: str, title: str | None = None) -> str:
    """Write data to path; format chosen by extension (.json .csv .html .pdf)."""
    ext = os.path.splitext(path)[1].lower()
    title = title or "Security report"
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if ext == ".pdf":
        to_pdf(data, path, title)
    else:
        text = {".json": to_json, ".csv": to_csv, ".html": lambda d: to_html(d, title), ".htm": lambda d: to_html(d, title)}.get(ext)
        if not text:
            raise ValueError("Unsupported export format; use .json, .csv, .html or .pdf")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text(data))
    return os.path.abspath(path)
