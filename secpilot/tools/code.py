"""Static code scan for common vulnerability patterns (OWASP Top 10 style).

Fast, dependency-free pattern rules. If Semgrep or Bandit are installed they
are run too and their results are merged in (much deeper analysis).
Pattern matches are leads, not proof - the agent should read the code to confirm.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess

from ..findings import Finding, iter_files, read_text, rel, report

PY = {".py"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
PHP = {".php"}
JAVA = {".java", ".kt"}
GO = {".go"}
RB = {".rb"}
CS = {".cs"}
ALL = PY | JS | PHP | JAVA | GO | RB | CS

# (id, exts, severity, regex, title, fix, cwe)
RULES = [
    # --- Python ---
    ("py-eval", PY, "high", r"(?<![\w.])(eval|exec)\s*\((?!\s*['\"])", "eval/exec on dynamic input", "Never eval untrusted data; use ast.literal_eval or explicit parsing.", "CWE-95"),
    ("py-pickle", PY, "high", r"\b(pickle|cPickle|dill|joblib)\.loads?\s*\(", "Unsafe deserialization (pickle)", "Don't unpickle untrusted data; use JSON or sign+verify the payload.", "CWE-502"),
    ("py-yaml-load", PY, "medium", r"\byaml\.(load|load_all)\s*\((?![^)]*Safe)", "yaml.load without SafeLoader", "Use yaml.safe_load().", "CWE-502"),
    ("py-shell-true", PY, "high", r"subprocess\.\w+\([^#\n]*shell\s*=\s*True", "subprocess with shell=True", "Pass a list of args with shell=False; never build shell strings from input.", "CWE-78"),
    ("py-os-system", PY, "high", r"\bos\.(system|popen)\s*\(", "os.system/os.popen command execution", "Use subprocess.run([...]) with a list of args.", "CWE-78"),
    ("py-sql-format", PY, "high", r"\.(execute|executemany|raw|executescript)\s*\(\s*(f['\"]|['\"][^'\"]*['\"]\s*(%|\+|\.format))", "SQL built with string formatting", "Use parameterized queries: cursor.execute('... WHERE id=%s', (id,)).", "CWE-89"),
    ("py-verify-false", PY, "medium", r"verify\s*=\s*False", "TLS certificate verification disabled", "Remove verify=False; fix the CA bundle instead.", "CWE-295"),
    ("py-weak-hash", PY, "low", r"hashlib\.(md5|sha1)\s*\(", "Weak hash (MD5/SHA1)", "Use SHA-256+; for passwords use argon2/bcrypt/scrypt.", "CWE-328"),
    ("py-debug", PY, "medium", r"\b(app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True)", "Debug mode enabled", "Disable debug in production (it can expose a remote console).", "CWE-489"),
    ("py-mktemp", PY, "medium", r"tempfile\.mktemp\s*\(", "Insecure temp file (mktemp)", "Use tempfile.mkstemp() or NamedTemporaryFile().", "CWE-377"),
    ("py-jwt-noverify", PY, "high", r"verify_signature['\"]\s*:\s*False|algorithms\s*=\s*\[\s*['\"]none['\"]", "JWT signature verification disabled", "Always verify JWT signatures with an explicit algorithm list.", "CWE-347"),
    ("py-flask-ssti", PY, "high", r"render_template_string\s*\(", "render_template_string (SSTI risk)", "Use render_template with files; never render user input as a template.", "CWE-1336"),
    ("py-bind-all", PY, "low", r"host\s*=\s*['\"]0\.0\.0\.0['\"]", "Service binds to all interfaces", "Bind to 127.0.0.1 unless it must be public (and then put it behind a proxy/firewall).", "CWE-1327"),
    # --- JavaScript / TypeScript ---
    ("js-eval", JS, "high", r"(?<![\w.])eval\s*\(|new\s+Function\s*\(", "eval / new Function", "Avoid dynamic code execution; parse data with JSON.parse.", "CWE-95"),
    ("js-xss-html", JS, "medium", r"\.(innerHTML|outerHTML)\s*=|dangerouslySetInnerHTML|document\.write\s*\(|v-html\s*=|\{@html", "Raw HTML injection sink (XSS)", "Use textContent / framework escaping, or sanitize with DOMPurify.", "CWE-79"),
    ("js-child-exec", JS, "high", r"\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^)\n]*\+)", "child_process exec with built string", "Use execFile/spawn with an args array.", "CWE-78"),
    ("js-sql-template", JS, "high", r"\.(query|execute|raw)\s*\(\s*(`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", "SQL built from strings", "Use parameterized queries / query builder placeholders.", "CWE-89"),
    ("js-tls-off", JS, "medium", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "TLS verification disabled", "Keep certificate verification on.", "CWE-295"),
    ("js-cors-star", JS, "low", r"origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*,\s*['\"]\*", "CORS allows any origin", "Restrict CORS to known origins, especially with credentials.", "CWE-942"),
    ("js-jwt-none", JS, "high", r"algorithms\s*:\s*\[\s*['\"]none['\"]|ignoreExpiration\s*:\s*true", "Weak JWT verification", "Specify allowed algorithms and enforce expiry.", "CWE-347"),
    ("js-nosql", JS, "medium", r"\.(find|findOne|update|deleteMany)\s*\(\s*req\.(body|query|params)", "NoSQL query built directly from request", "Validate/whitelist fields; cast to expected types (prevents $ne/$gt injection).", "CWE-943"),
    ("js-open-redirect", JS, "medium", r"res\.redirect\s*\(\s*req\.(query|body|params)", "Open redirect", "Only redirect to allow-listed paths/hosts.", "CWE-601"),
    ("js-path-trav", JS, "medium", r"(readFile|readFileSync|createReadStream|sendFile)\s*\([^)]*req\.(query|body|params)", "File path from request (path traversal)", "Resolve the path and verify it stays inside an allowed base folder.", "CWE-22"),
    # --- PHP ---
    ("php-cmd", PHP, "high", r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)", "Command execution from user input", "Never pass request data to the shell; use escapeshellarg + allow-lists.", "CWE-78"),
    ("php-sql", PHP, "high", r"(mysqli?_query|->query)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)", "SQL with request data", "Use PDO prepared statements.", "CWE-89"),
    ("php-unserialize", PHP, "high", r"unserialize\s*\(\s*\$_", "unserialize on user input", "Use json_decode instead.", "CWE-502"),
    ("php-include", PHP, "high", r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)", "File inclusion from user input", "Map inputs to an allow-list of files.", "CWE-98"),
    ("php-echo-xss", PHP, "medium", r"echo\s+\$_(GET|POST|REQUEST|COOKIE)", "Reflected XSS", "Escape with htmlspecialchars($x, ENT_QUOTES, 'UTF-8').", "CWE-79"),
    # --- Java / Kotlin ---
    ("java-sql", JAVA, "high", r"(executeQuery|executeUpdate|execute|prepareStatement)\s*\(\s*\"[^\"]*\"\s*\+", "SQL string concatenation", "Use PreparedStatement with ? placeholders.", "CWE-89"),
    ("java-exec", JAVA, "medium", r"Runtime\.getRuntime\(\)\.exec\s*\(", "Runtime.exec", "Use ProcessBuilder with an args list; never pass user input to a shell.", "CWE-78"),
    ("java-deser", JAVA, "medium", r"new\s+ObjectInputStream\s*\(", "Java native deserialization", "Avoid ObjectInputStream on untrusted data; use JSON + allow-listed types.", "CWE-502"),
    ("java-xxe", JAVA, "medium", r"DocumentBuilderFactory\.newInstance\(\)", "XML parser (check XXE hardening)", "Disable DTDs: setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true).", "CWE-611"),
    # --- Go ---
    ("go-tls-skip", GO, "medium", r"InsecureSkipVerify\s*:\s*true", "TLS verification disabled", "Remove InsecureSkipVerify.", "CWE-295"),
    ("go-sql-sprintf", GO, "high", r"(Query|Exec|QueryRow)(Context)?\s*\([^)]*fmt\.Sprintf", "SQL built with Sprintf", "Use placeholders: db.Query(\"... WHERE id = $1\", id).", "CWE-89"),
    ("go-shell", GO, "medium", r"exec\.Command\s*\(\s*\"(sh|bash|cmd)\"", "Shell command execution", "Call the binary directly with explicit args.", "CWE-78"),
    # --- Ruby ---
    ("rb-eval", RB, "high", r"\b(eval|instance_eval|class_eval)\s*\(?\s*params", "eval on params", "Never eval request data.", "CWE-95"),
    ("rb-sql", RB, "high", r"\.(where|find_by_sql|execute)\s*\(\s*\"[^\"]*#\{", "SQL string interpolation", "Use placeholders: where('id = ?', id).", "CWE-89"),
    # --- C# ---
    ("cs-sql", CS, "high", r"new\s+SqlCommand\s*\(\s*\"[^\"]*\"\s*\+|SqlCommand\s*\(\s*\$\"", "SQL string concatenation", "Use SqlParameter / parameterized queries.", "CWE-89"),
    ("cs-binfmt", CS, "high", r"BinaryFormatter", "BinaryFormatter deserialization", "BinaryFormatter is unsafe; use System.Text.Json.", "CWE-502"),
]
COMPILED = [(i, e, s, re.compile(r), t, f, c) for i, e, s, r, t, f, c in RULES]


def _run_semgrep(root: str) -> list[Finding]:
    exe = shutil.which("semgrep")
    if not exe:
        return []
    try:
        p = subprocess.run([exe, "scan", "--config", "auto", "--json", "--quiet", root],
                           capture_output=True, text=True, timeout=600)
        data = json.loads(p.stdout or "{}")
    except Exception:
        return []
    sevmap = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
    out = []
    for r in data.get("results", [])[:300]:
        ex = r.get("extra", {})
        out.append(Finding(sevmap.get(ex.get("severity", ""), "medium"), ex.get("message", r.get("check_id", ""))[:200],
                           f"{rel(r.get('path', ''), root)}:{r.get('start', {}).get('line', '?')}",
                           "", "See semgrep rule docs.", "semgrep:" + r.get("check_id", "")))
    return out


def _run_bandit(root: str) -> list[Finding]:
    exe = shutil.which("bandit")
    if not exe or not os.path.isdir(root):
        return []
    try:
        p = subprocess.run([exe, "-r", root, "-f", "json", "-q", "-x", ",".join(["node_modules", ".venv", "venv", "tests"])],
                           capture_output=True, text=True, timeout=600)
        data = json.loads(p.stdout or "{}")
    except Exception:
        return []
    out = []
    for r in data.get("results", [])[:300]:
        out.append(Finding(r.get("issue_severity", "MEDIUM").lower(), r.get("issue_text", "")[:200],
                           f"{rel(r.get('filename', ''), root)}:{r.get('line_number', '?')}", "",
                           r.get("more_info", ""), "bandit:" + r.get("test_id", "")))
    return out


def scan_code(path: str = ".", use_external: bool = True, max_findings: int = 300) -> dict:
    """Pattern-based SAST over a file or folder (+ semgrep/bandit if installed)."""
    root = os.path.abspath(path)
    findings: list[Finding] = []
    files = 0
    for fp in iter_files(root, ALL):
        ext = os.path.splitext(fp)[1].lower()
        text = read_text(fp)
        if text is None:
            continue
        files += 1
        lines = text.splitlines()
        for ln, line in enumerate(lines, 1):
            s = line.strip()
            if s.startswith(("#", "//", "*", "/*")):
                continue
            for rid, exts, sev, rx, title, fix, cwe in COMPILED:
                if ext in exts and rx.search(line):
                    findings.append(Finding(sev, title, f"{rel(fp, root)}:{ln}", s[:200], fix, f"{rid} ({cwe})"))
            if len(findings) >= max_findings:
                break
        if len(findings) >= max_findings:
            break
    engines = ["secpilot-patterns"]
    if use_external:
        sg, bd = _run_semgrep(root), _run_bandit(root)
        if sg:
            engines.append("semgrep")
        if bd:
            engines.append("bandit")
        findings += sg + bd
    tip = None
    if use_external and len(engines) == 1:
        tip = "For deeper analysis install semgrep (`pip install semgrep`) and/or bandit (`pip install bandit`) - they are picked up automatically."
    return report("scan_code", root, findings, files_scanned=files, engines=engines,
                  note="Pattern hits are leads: read the code to confirm before fixing.", tip=tip)
