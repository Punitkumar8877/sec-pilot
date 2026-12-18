"""SecPilot web dashboard for the vulnerability scanner.

    python -m secpilot dashboard          -> opens http://127.0.0.1:8787

Runs only on 127.0.0.1, needs a per-session token (so other websites can't drive it),
and every target still has to be in scope.yaml.
"""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import export as EX
from .scope import ScopeError, load_scope
from .tools.vulnscan import DEFAULT_PORTS, scan_vulnerabilities

TOKEN = secrets.token_urlsafe(24)
STATE: dict = {"last": None, "running": False}
LOCK = threading.Lock()

PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>SecPilot · Vulnerability Scanner</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
:root{color-scheme:dark;--bg:#0b1220;--card:#0f172a;--line:#1e3a5f;--acc:#38bdf8}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,Segoe UI,sans-serif;background:var(--bg);color:#e2e8f0}
header{padding:18px 28px;border-bottom:1px solid var(--line);background:linear-gradient(120deg,#0f2a4a,#0b1220);display:flex;align-items:center;gap:14px}
header h1{margin:0;font-size:22px}header h1 span{color:var(--acc)}header small{color:#94a3b8}
main{padding:20px 28px;display:grid;gap:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.card h2{margin:0 0 12px;font-size:13px;letter-spacing:.08em;text-transform:uppercase;color:var(--acc)}
form{display:grid;grid-template-columns:2fr 2fr auto auto auto;gap:10px;align-items:end}
label{font-size:12px;color:#94a3b8;display:grid;gap:4px}
input[type=text]{background:#0b1220;border:1px solid #334155;color:#e2e8f0;border-radius:8px;padding:9px 11px;font:inherit}
.chk{display:flex;gap:6px;align-items:center;font-size:13px;color:#cbd5e1;padding-bottom:9px}
button{background:var(--acc);color:#04111f;border:0;border-radius:8px;padding:10px 18px;font-weight:700;cursor:pointer}
button:disabled{opacity:.5;cursor:wait}button.ghost{background:transparent;color:var(--acc);border:1px solid var(--acc);padding:6px 12px;font-weight:600}
.scope{font-size:12px;color:#94a3b8;margin-top:10px}.scope code{background:#1e293b;padding:1px 6px;border-radius:4px;margin-right:4px}
.grid{display:grid;grid-template-columns:300px 1fr;gap:18px}
.donut{width:150px;height:150px;border-radius:50%;display:grid;place-items:center;margin:4px auto 12px;background:#334155}
.donut div{width:98px;height:98px;border-radius:50%;background:var(--card);display:grid;place-items:center;text-align:center}
.donut b{font-size:30px;line-height:1;display:block}.donut span{font-size:11px;color:#94a3b8}
ul.legend{list-style:none;margin:0;padding:0;display:grid;gap:6px}ul.legend li{display:flex;gap:8px;align-items:center;cursor:pointer;padding:2px 6px;border-radius:6px}
ul.legend li.off{opacity:.35}ul.legend i{width:12px;height:12px;border-radius:3px}ul.legend b{margin-left:auto}
.meta{font-size:12px;color:#94a3b8;margin-top:12px;display:grid;gap:2px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #1e293b;vertical-align:top}
th{font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:.05em}
.sev{color:#fff;font-weight:700;font-size:11px;padding:2px 7px;border-radius:4px;white-space:nowrap}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;white-space:nowrap}.dim{color:#94a3b8;font-size:12px}
.kev{background:#7f1d1d;color:#fecaca;font-size:10px;padding:1px 5px;border-radius:3px;margin-left:6px}
.exports{display:flex;gap:8px;flex-wrap:wrap}#status{font-size:13px;color:#fbbf24;min-height:20px}
.empty{color:#64748b;text-align:center;padding:30px}a{color:var(--acc)}
</style></head><body>
<header><div style="font-size:30px">🛡️</div><div><h1>Sec<span>Pilot</span> · Vulnerability Scanner</h1>
<small>Scan systems you own → find open services → match versions to CVEs → fix</small></div></header>
<main>
<div class="card"><h2>Target</h2>
<form id="f">
<label>IP / hostname / range (e.g. 192.168.1.10, 10.0.0.0/24, 10.0.0.5-20)<input type="text" id="target" required></label>
<label>Ports (blank = 42 common ports)<input type="text" id="ports" placeholder="22,80,443,3306"></label>
<div class="chk"><input type="checkbox" id="nvd" checked><label for="nvd" style="display:inline">NVD lookup</label></div>
<div class="chk"><input type="checkbox" id="nmap"><label for="nmap" style="display:inline">use nmap</label></div>
<button id="go">Scan</button></form>
<div class="scope">Authorized targets (scope.yaml): <span id="scope"></span></div>
<div id="status"></div></div>
<div class="grid">
<div class="card"><h2>Summary</h2><div class="donut" id="donut"><div><b id="total">0</b><span>vulnerabilities</span></div></div>
<ul class="legend" id="legend"></ul><div class="meta" id="meta"></div>
<h2 style="margin-top:16px">Export</h2><div class="exports">
<button class="ghost" data-f="pdf">PDF</button><button class="ghost" data-f="html">HTML</button><button class="ghost" data-f="csv">CSV</button><button class="ghost" data-f="json">JSON</button></div></div>
<div style="display:grid;gap:18px;align-content:start">
<div class="card"><h2>Discovered services</h2><div id="services"><div class="empty">Run a scan to see open ports and services.</div></div></div>
<div class="card"><h2>Vulnerabilities &amp; misconfigurations</h2><div id="findings"><div class="empty">No results yet.</div></div></div>
</div></div></main>
<script>
const TOKEN="__TOKEN__";const SEV=["critical","high","medium","low","info"];
const COL={critical:"#dc2626",high:"#f97316",medium:"#eab308",low:"#22c55e",info:"#64748b",ok:"#22c55e"};
let last=null;const hidden=new Set(["info"]);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const badge=s=>`<span class="sev" style="background:${COL[s]||"#64748b"}">${esc(s).toUpperCase()}</span>`;
fetch("/api/scope",{headers:{"X-SecPilot-Token":TOKEN}}).then(r=>r.json()).then(j=>{
 document.getElementById("scope").innerHTML=j.targets.length?j.targets.map(t=>`<code>${esc(t)}</code>`).join(""):"<b style='color:#f87171'>none - edit scope.yaml first</b>";
 if(j.targets.length)document.getElementById("target").value=j.targets[0];});
function render(){
 if(!last)return;const f=last.findings||[];const c={};SEV.forEach(s=>c[s]=0);f.forEach(x=>c[x.severity]++);
 const tot=f.filter(x=>x.severity!=="info").length;document.getElementById("total").textContent=tot;
 let acc=0,stops=[];const sum=SEV.filter(s=>s!=="info").reduce((a,s)=>a+c[s],0)||1;
 SEV.filter(s=>s!=="info").forEach(s=>{if(c[s]){stops.push(`${COL[s]} ${acc/sum*360}deg ${(acc+c[s])/sum*360}deg`);acc+=c[s];}});
 document.getElementById("donut").style.background=stops.length?`conic-gradient(${stops.join(",")})`:"#22c55e";
 document.getElementById("legend").innerHTML=SEV.map(s=>`<li data-s="${s}" class="${hidden.has(s)?"off":""}"><i style="background:${COL[s]}"></i>${s[0].toUpperCase()+s.slice(1)}<b>${c[s]}</b></li>`).join("");
 document.querySelectorAll("#legend li").forEach(li=>li.onclick=()=>{const s=li.dataset.s;hidden.has(s)?hidden.delete(s):hidden.add(s);render();});
 document.getElementById("meta").innerHTML=`<div>Hosts scanned: ${last.hosts_scanned} · up: ${last.hosts_up}</div><div>Ports/host: ${last.ports_per_host} · ${last.duration_s}s</div><div>Engine: ${esc(last.engine)}</div><div>CVE sources: ${esc((last.cve_sources||[]).join(", "))}</div>`;
 const sv=last.services||[];
 document.getElementById("services").innerHTML=sv.length?`<table><tr><th>IP / Host</th><th>Port</th><th>Service</th><th>Product / version</th><th>Risk</th></tr>${sv.map(s=>`<tr><td class="mono">${esc(s.host)}</td><td class="mono">${s.port}/tcp</td><td>${esc(s.service)}</td><td>${esc(s.product||s.banner)}</td><td>${badge(s.risk)}</td></tr>`).join("")}</table>`:`<div class="empty">No open ports found.</div>`;
 const vis=f.filter(x=>!hidden.has(x.severity));
 document.getElementById("findings").innerHTML=vis.length?`<table><tr><th>Severity</th><th>Where</th><th>Vulnerability</th><th>Solution</th></tr>${vis.map(x=>{const e=x.extra||{};return `<tr><td>${badge(x.severity)}</td><td class="mono">${esc(x.location)}</td><td><b>${esc(x.title)}</b>${e.kev?'<span class="kev">EXPLOITED</span>':""}<div class="dim">${esc(x.detail)} ${e.url?`<a href="${esc(e.url)}" target="_blank">NVD ↗</a>`:""}</div></td><td>${esc(x.fix)}</td></tr>`}).join("")}</table>`:`<div class="empty">Nothing to show${f.length?" (some severities hidden - click the legend)":" 🎉"}.</div>`;
 if(last.note)document.getElementById("findings").insertAdjacentHTML("beforeend",`<p class="dim">${esc(last.note)}</p>`);
}
document.getElementById("f").onsubmit=async e=>{e.preventDefault();const b=document.getElementById("go"),st=document.getElementById("status");
 b.disabled=true;st.style.color="#fbbf24";st.textContent="Scanning… (NVD lookups are rate-limited; first scan of a version can take ~10 s each)";
 try{const r=await fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json","X-SecPilot-Token":TOKEN},
  body:JSON.stringify({target:target.value.trim(),ports:ports.value.trim(),nvd:nvd.checked,nmap:nmap.checked})});
  const j=await r.json();if(!r.ok)throw new Error(j.error||r.statusText);last=j;render();st.style.color="#4ade80";st.textContent="Scan complete.";}
 catch(err){st.style.color="#f87171";st.textContent=err.message;}finally{b.disabled=false;}};
document.querySelectorAll("[data-f]").forEach(b=>b.onclick=()=>{if(!last){alert("Run a scan first");return;}location.href=`/api/export?fmt=${b.dataset.f}&token=${TOKEN}`;});
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "SecPilot"

    def log_message(self, *a):  # quiet
        pass

    def _ok_origin(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ("127.0.0.1", "localhost")  # blocks DNS-rebinding

    def _token(self) -> bool:
        q = parse_qs(urlparse(self.path).query)
        return secrets.compare_digest(self.headers.get("X-SecPilot-Token") or (q.get("token") or [""])[0], TOKEN)

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, default=str).encode(), "application/json")

    def do_GET(self):
        if not self._ok_origin():
            return self._json(403, {"error": "bad host"})
        u = urlparse(self.path)
        if u.path == "/":
            return self._send(200, PAGE.replace("__TOKEN__", TOKEN).encode(), "text/html; charset=utf-8")
        if not self._token():
            return self._json(403, {"error": "bad token"})
        if u.path == "/api/scope":
            return self._json(200, {"targets": load_scope(), "default_ports": DEFAULT_PORTS})
        if u.path == "/api/export":
            if not STATE["last"]:
                return self._json(400, {"error": "no scan yet"})
            fmt = (parse_qs(u.query).get("fmt") or ["html"])[0]
            if fmt not in ("json", "csv", "html", "pdf"):
                return self._json(400, {"error": "bad format"})
            title = f"Vulnerability scan of {STATE['last']['target']}"
            if fmt == "pdf":
                tmp = os.path.join(tempfile.mkdtemp(), "report.pdf")
                try:
                    EX.to_pdf(STATE["last"], tmp, title)
                except RuntimeError as e:
                    return self._json(500, {"error": str(e)})
                with open(tmp, "rb") as fh:
                    body = fh.read()
                ctype = "application/pdf"
            else:
                body = {"json": EX.to_json, "csv": EX.to_csv, "html": lambda d: EX.to_html(d, title)}[fmt](STATE["last"]).encode()
                ctype = {"json": "application/json", "csv": "text/csv", "html": "text/html"}[fmt]
            return self._send(200, body, ctype, {"Content-Disposition": f'attachment; filename="secpilot-vulnscan.{fmt}"'})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._ok_origin() or not self._token():
            return self._json(403, {"error": "forbidden"})
        if urlparse(self.path).path != "/api/scan":
            return self._json(404, {"error": "not found"})
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            ports = [int(p) for p in str(req.get("ports") or "").replace(" ", "").split(",") if p] or None
        except (ValueError, json.JSONDecodeError):
            return self._json(400, {"error": "bad request"})
        if not LOCK.acquire(blocking=False):
            return self._json(409, {"error": "a scan is already running"})
        try:
            res = scan_vulnerabilities(str(req.get("target", "")), ports, bool(req.get("nvd", True)), bool(req.get("nmap", False)))
            STATE["last"] = res
            self._json(200, res)
        except ScopeError as e:
            self._json(403, {"error": f"OUT OF SCOPE: {e}"})
        except Exception as e:
            self._json(400, {"error": f"{type(e).__name__}: {e}"})
        finally:
            LOCK.release()


def serve(port: int = 8787, open_browser: bool = True) -> None:
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"SecPilot dashboard running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
