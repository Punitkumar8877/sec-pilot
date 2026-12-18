# 🛡️ SecPilot - your defensive security copilot

One security toolkit, three ways to use it:

| Mode | What it is | Needs |
|---|---|---|
| **1. Claude Code in VS Code** (recommended) | Open this folder in VS Code → the Claude Code extension gets security tools, 5 specialist subagents and 11 slash commands (`/sec-audit`, `/incident`, ...) | Claude Code extension + your Claude plan |
| **2. Standalone AI agent** | `secpilot chat` - a terminal chat agent (Claude Opus 5.5) using the same tools | Anthropic API access (billed per use) |
| **3. Plain scanner** | `secpilot scan .` - run any check directly; works in CI | Nothing (Python only) |

## What it covers

| Area | Checks |
|---|---|
| **Code & dependencies** | Leaked secrets (AWS/GitHub/Stripe/OpenAI/Anthropic keys, private keys, DB URLs, `.env` not gitignored) · SAST for SQLi, XSS, command injection, SSTI, deserialization, path traversal, TLS-off, weak crypto in Python/JS/TS/PHP/Java/Go/Ruby/C# (+ semgrep/bandit if installed) · vulnerable packages via OSV.dev (pip, npm, Go, Cargo, Composer, RubyGems) |
| **Servers & cloud config** | Dockerfile · docker-compose · Kubernetes · Terraform (AWS/GCP/Azure) · sshd_config · nginx · GitHub Actions · read-only hardening check of your own machine (Linux/macOS/Windows: firewall, SSH, updates, disk encryption, Defender/Gatekeeper, exposed services) |
| **Vulnerability scanner** | IP / hostname / CIDR / range → open ports → service + version detection (banners, safe probes, optional `nmap -sV`) → CVE matching (built-in rules + live NVD + CISA KEV) → risk level + fix · web dashboard · export PDF / HTML / CSV / JSON |
| **Websites & networks you own** | TLS cert & legacy protocols · security headers · cookie flags · HTTPS redirect · exposed `.git`/`.env` · open ports (databases, RDP, SMB, Redis, Docker API...) · SPF / DKIM / DMARC / CAA / DNSSEC |
| **Logs & incident response** | SSH brute force & *successful login after brute force* · suspicious sudo / new users · web attacks (SQLi, XSS, LFI, RCE, Log4Shell, scanners) in nginx/Apache logs · CVE intel (NVD + CISA KEV "actively exploited" + EPSS) · NIST 800-61 incident playbook |

---

## Setup (5 minutes)

**Requirements:** Python 3.10+ and VS Code.

**Windows (PowerShell):**
```powershell
cd secpilot
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

**macOS / Linux:**
```bash
cd secpilot && ./setup.sh
```

The setup script creates `.venv`, installs SecPilot, and points `.mcp.json` at it.

Optional, for deeper scanning:
```bash
.venv/bin/pip install semgrep bandit pip-audit      # Windows: .\.venv\Scripts\pip install ...
```

### ⚠️ Set your scope (important)
Edit **`scope.yaml`** and list only the domains, IPs and networks you **own or have written permission to test**.
Website and port checks refuse any other target. Claude is not allowed to edit this file, so you stay in control.

---

## Mode 1 - Claude Code in VS Code

1. Install the **Claude Code** extension in VS Code (VS Code will suggest it, since it's in `.vscode/extensions.json`).
2. **File → Open Folder… →** `secpilot`. When Claude Code asks, approve the `secpilot` MCP server.
3. Open the Claude Code panel and try:

| Command | What it does |
|---|---|
| `/sec-audit path/to/your/project` | Full audit (code + secrets + deps + infra + threat model) → report in `reports/` |
| `/sec-review` | Security review of your uncommitted changes (or `/sec-review main` for a branch) |
| `/malware-scan path` | Malware hunt in any project/website folder: web shells, backdoors, injected or obfuscated code, suspicious files, inside zips (`recent 30` lists recently changed files) |
| `/secrets-scan path` | Leaked credentials + how to rotate/purge them |
| `/deps-audit path` | Vulnerable packages + exploited-in-the-wild check + upgrade plan |
| `/harden path` or `/harden host` | Infra/config hardening, or a hardening plan for this machine |
| `/vuln-scan 192.168.1.0/24` | Vulnerability scan: services, versions, CVEs, misconfigs (in-scope only) |
| `/web-check yourdomain.com` | TLS, headers, exposed files, ports, SPF/DMARC (in-scope only) |
| `/site-check anysite.com` | **Any site**, passive: TLS, headers, cookies, HTTPS redirect, SPF/DMARC (no probing, no scope needed) |
| `/triage-logs /var/log/auth.log` | Attack & compromise analysis of logs |
| `/cve CVE-2024-6387` | Explain a CVE and check whether you're affected |
| `/threat-model` | STRIDE threat model with data-flow diagram |
| `/incident what happened` | Guided incident response |

You can also just ask in plain language, for example *"Is my Django app in ~/code/shop safe to deploy?"*.
Claude picks the right subagent (`appsec-reviewer`, `infra-hardener`, `network-auditor`, `incident-responder`, `threat-modeler`).

**To use SecPilot on your other projects:** either keep this folder open and pass the project's path
(`/sec-audit C:\code\myapp`), or copy `.claude/`, `.mcp.json`, `CLAUDE.md` and `scope.yaml` into the other project.

**Built-in safety rails** (`.claude/settings.json`): read-only scans run without prompts, website and port checks ask first,
Claude can't read `.env` or key files, and it can't edit `scope.yaml`.

---

## Mode 2 - Standalone AI agent

Sign in once:
```bash
ant auth login        # or set ANTHROPIC_API_KEY=sk-ant-...
```
> If Claude Code later warns that its own `/login` is expiring, run `/login` there first, so Claude Code
> doesn't switch to this API sign-in (which would bill the Console organization).

```bash
secpilot chat -w path/to/project          # interactive
secpilot ask "audit this project and write a report" -w path/to/project
secpilot ask "analyze /var/log/auth.log, anything compromised?" --report ir.md
```
In chat: `/save file.md` saves the last answer, `/reset` starts over, and `/exit` quits.

- Model: `claude-opus-5-5` (set `--model` or `SECPILOT_MODEL` to change). Adaptive thinking runs at `--effort high` (low/medium are cheaper).
- The agent asks **y/N before every website or port check**. `--yes` auto-approves, and only for in-scope targets.
- It can read files in the workspace to confirm findings. It asks before reading anything outside. It never edits your code.
- It saves Markdown reports to `reports/`. It can also search the web for fresh advisories.
- Server-side fallback is enabled. If the safety classifier declines a legit security request, the API retries on a
  fallback model automatically. If you still get declines for legitimate defensive work, see Anthropic's
  [Cyber Verification Program](https://support.claude.com/en/articles/14604842).

---

## 🔎 Vulnerability scanner

```
Set target  →  Scan ports & services  →  Match versions to CVEs  →  Risk + fix  →  Report (PDF/HTML/CSV/JSON)
```

```bash
secpilot vulnscan 192.168.1.10                       # one host, 42 common ports
secpilot vulnscan 192.168.1.0/24 --ports 22,80,443   # a whole subnet (max 256 hosts)
secpilot vulnscan 10.0.0.5-20 --export reports/scan.pdf
secpilot vulnscan myserver.example.com --nmap         # use nmap -sV if installed (better detection)
secpilot vulnscan 192.168.1.10 --no-nvd               # offline: built-in CVE rules only
secpilot dashboard                                    # web dashboard at http://127.0.0.1:8787
```

**What it detects:**
- **Known CVEs by version**, for example Apache 2.4.49 (CVE-2021-41773), the vsftpd 2.3.4 backdoor, regreSSHion in OpenSSH 8.5–9.7 (CVE-2024-6387),
  Heartbleed in OpenSSL 1.0.1–1.0.1f, and Exim "Return of the WIZard". Anything else is matched live against NVD,
  with **CISA KEV "actively exploited"** flags.
- **End-of-life software**, such as PHP < 8.2, MySQL 5.x, OpenSSL 1.x, and Apache 2.2.
- **Dangerous misconfigurations**, such as Redis, Docker API, or Elasticsearch with no authentication, anonymous FTP, Telnet,
  RDP/SMB/databases reachable from the network, TLS 1.0/1.1, and untrusted certificates.

**Practice safely first:** `python examples/vuln-lab.py` starts fake "vulnerable" services on your own machine.
Then scan them:
```bash
secpilot vulnscan 127.0.0.1 --ports 2222,2121,8080,33306,6379,9200,2375 --export reports/lab.html
```

**Tips**
- Get a free NVD API key (nvd.nist.gov/developers/request-an-api-key) and `set NVD_API_KEY=...`. Lookups get about 10× faster.
  NVD results are cached for 24 h in `~/.cache/secpilot`.
- Version matching can't see **distro backports**. Ubuntu's "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10" may already be patched.
  Verify on the host with `apt changelog openssh-server | grep CVE-2024-6387`.
- Results show what's reachable *from where you run the scan*. Scan from outside your network to see the internet's view.
- It's a safe scanner: it reads banners and sends normal requests (HEAD /, PING, version). It never exploits anything or brute-forces.

---

## Mode 3 - Plain scanner (no AI, works in CI)

```bash
secpilot scan .                           # secrets + code + deps + config + malware
secpilot malware path/to/site --recent-days 30   # backdoors, injected code, suspicious files (+ recent changes)
secpilot secrets . | code . | deps . | config .
secpilot host                             # harden-check this machine
secpilot logs /var/log/nginx/access.log
secpilot cve CVE-2024-3094                # or: secpilot cve "openssh 9.6"
secpilot dns yourdomain.com
secpilot web https://yourdomain.com       # in-scope only
secpilot web anysite.com --public         # any site: passive, browser-level checks only
secpilot ports your.server.ip --ports 22,80,443,3306
secpilot scan . --export report.html      # or .pdf .csv .json
secpilot scan . --json                    # machine-readable
secpilot scan . --fail-on high            # exit 1 → use as a CI gate
```
VS Code: **Terminal → Run Task… → SecPilot: …** runs any of these with prompts.
For a CI gate on your own repos, see `examples/ci/secpilot.yml`.

## Try it on the demo
`examples/vulnerable-demo/` is a **deliberately insecure** project with sample attack logs:
```bash
secpilot scan examples/vulnerable-demo
secpilot logs examples/vulnerable-demo/logs
```
Or, in Claude Code: `/sec-audit examples/vulnerable-demo`.

---

## Project layout
```
secpilot/
├── CLAUDE.md                  # security playbook Claude Code follows
├── .mcp.json                  # registers the secpilot MCP server
├── .claude/
│   ├── settings.json          # permissions / safety rails
│   ├── agents/                # 5 specialist subagents
│   └── commands/              # 10 slash commands
├── .vscode/                   # recommended extensions + tasks
├── scope.yaml                 # ← YOUR authorized targets
├── secpilot/
│   ├── agent.py               # standalone Claude agent
│   ├── mcp_server.py          # MCP server for Claude Code
│   ├── dashboard.py           # vulnerability scanner web dashboard
│   ├── export.py              # PDF / HTML / CSV / JSON reports
│   ├── __main__.py            # CLI
│   ├── scope.py               # authorization guard
│   └── tools/                 # secrets, code, deps, config, host, web, network, logs, cve, vulnscan
├── examples/                  # vulnerable demo project, vuln-lab.py, CI workflow
├── tests/                     # python -m unittest discover -s tests
└── reports/                   # generated reports land here
```

## Extending it
Add a check in `secpilot/tools/<name>.py` that returns `report(...)` (see `findings.py`). Then:
1. Register it in `secpilot/tools/__init__.py` (the standalone agent and CLI pick it up).
2. Add a `@server.tool()` wrapper in `secpilot/mcp_server.py` (Claude Code picks it up).
3. Add a test in `tests/test_tools.py`.

Ideas: Shodan/Censys lookups for your own IPs, AWS/Azure/GCP account audits via their SDKs (or run `prowler`),
Windows Event Log (EVTX) parsing, a VirusTotal hash lookup, SBOM generation (`syft`), container image scanning (`trivy image`).

## Responsible use
SecPilot is for **defensive** work on systems you own or are authorized to assess. Pattern-based
results are leads, not proof. Confirm them before acting, and never treat "no findings" as "secure".
