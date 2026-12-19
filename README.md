<div align="center">

# 🛡️ SecPilot

**Your defensive security copilot for code, servers, websites and incidents.**

Use it as a set of tools inside Claude Code, as a standalone AI agent, or as a plain scanner for CI.

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-555)
![Claude Code](https://img.shields.io/badge/Claude%20Code-MCP%20server-D97757)
![Use](https://img.shields.io/badge/use-defensive%20only-2EA44F)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Quick start](#-quick-start) · [What it checks](#-what-it-checks) · [Claude Code](#1-claude-code-in-vs-code-recommended) · [AI agent](#2-standalone-ai-agent) · [CLI](#3-plain-scanner-no-ai-works-in-ci) · [Vulnerability scanner](#-vulnerability-scanner) · [Extending](#-extending-it)

</div>

---

## ✨ Three ways to use it

| | Mode | What you get | Needs |
|---|---|---|---|
| 🧩 | **[Claude Code in VS Code](#1-claude-code-in-vs-code-recommended)** *(recommended)* | Security tools, 5 specialist subagents and 13 slash commands (`/sec-audit`, `/malware-scan`, `/incident`, …) | Claude Code extension + a Claude plan |
| 🤖 | **[Standalone AI agent](#2-standalone-ai-agent)** | `secpilot chat`: a terminal agent (Claude Opus 5.5) using the same tools | Anthropic API access (billed per use) |
| ⚙️ | **[Plain scanner](#3-plain-scanner-no-ai-works-in-ci)** | `secpilot scan .`: run any check directly, with a CI gate | Python only |

## 🔍 What it checks

| Area | Checks |
|---|---|
| 🔑 **Secrets** | AWS / GitHub / Stripe / OpenAI / Anthropic keys, private keys, DB URLs, `.env` files not gitignored. Values are always masked in output |
| 🧪 **Code (SAST)** | SQLi, XSS, command injection, SSTI, unsafe deserialization, path traversal, TLS verification off, weak crypto in Python / JS / TS / PHP / Java / Go / Ruby / C# (plus semgrep / bandit if installed) |
| 📦 **Dependencies** | Vulnerable packages via OSV.dev (pip, npm, Go, Cargo, Composer, RubyGems), with a per-package upgrade plan |
| 🦠 **Malware** | Web shells and backdoors (PHP, ASP, JSP, Python), obfuscated or encoded code, injected JS (hidden iframes, card skimmers, crypto miners, cloaked redirects, SEO spam), code hidden in images, suspicious file names and double extensions, `.htaccess` persistence, files inside `.zip`, optional YARA rules |
| 🏗️ **Infra & config** | Dockerfile · docker-compose · Kubernetes · Terraform (AWS / GCP / Azure) · sshd_config · nginx · GitHub Actions · read-only hardening check of this machine (firewall, SSH, updates, disk encryption, Defender / Gatekeeper, exposed services) |
| 🌐 **Websites & email** | TLS certificate and legacy protocols · security headers · cookie flags · HTTPS redirect · exposed `.git` / `.env` · SPF / DKIM / DMARC / CAA / DNSSEC. A **passive mode** works on any public site |
| 📡 **Networks** | Open ports and services, version detection, CVE matching (built-in rules + NVD + CISA KEV), risk level and fix, web dashboard, PDF / HTML / CSV / JSON export |
| 🚨 **Logs & incidents** | SSH brute force and *successful login after brute force*, suspicious sudo / new users, web attacks (SQLi, XSS, LFI, RCE, Log4Shell, scanners) in nginx / Apache logs, CVE intel (NVD + CISA KEV + EPSS), NIST 800-61 incident playbook |

---

## 🚀 Quick start

**Requirements:** Python 3.10+, plus VS Code if you want to use it from Claude Code.

```bash
git clone https://github.com/Punitkumar8877/sec-pilot.git
cd sec-pilot
```

<table>
<tr><th>Windows (PowerShell)</th><th>macOS / Linux</th></tr>
<tr><td>

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
.\.venv\Scripts\Activate.ps1
secpilot scan examples\vulnerable-demo
```

</td><td>

```bash
./setup.sh
source .venv/bin/activate
secpilot scan examples/vulnerable-demo
```

</td></tr>
</table>

The setup script creates `.venv`, installs SecPilot, and writes `.mcp.json` so Claude Code can find the tools.

Optional deeper scanners:

```bash
pip install semgrep bandit pip-audit
```

> [!IMPORTANT]
> **Set your scope before scanning anything over the network.** Edit [`scope.yaml`](scope.yaml) and list only the domains, IPs and networks you **own or have written permission to test**. Port, vulnerability and full website checks refuse every other target, and Claude is not allowed to edit this file, so you stay in control.
> The passive `/site-check` (`secpilot web <url> --public`) works on any site, because it only does what a browser does.

---

## 1. Claude Code in VS Code *(recommended)*

1. Install the **Claude Code** extension. VS Code suggests it, because it's listed in `.vscode/extensions.json`.
2. **File → Open Folder… →** `sec-pilot`. When Claude Code asks, approve the `secpilot` MCP server.
3. Open the Claude Code panel and run a command, or just ask in plain language:
   *"Is my Django app in ~/code/shop safe to deploy?"*

| Command | What it does |
|---|---|
| `/sec-audit path` | Full audit (code, secrets, deps, infra, threat model), with a report in `reports/` |
| `/sec-review` | Security review of your uncommitted changes (`/sec-review main` for a branch) |
| `/malware-scan path` | Web shells, backdoors, injected or obfuscated code, suspicious files, inside zips (`recent 30` lists recently changed files) |
| `/secrets-scan path` | Leaked credentials, plus how to rotate and purge them |
| `/deps-audit path` | Vulnerable packages, exploited-in-the-wild check and an upgrade plan |
| `/harden path` · `/harden host` | Infra / config hardening, or a hardening plan for this machine |
| `/vuln-scan 192.168.1.0/24` | Services, versions, CVEs and misconfigurations *(in scope only)* |
| `/web-check yourdomain.com` | TLS, headers, exposed files, ports, SPF / DMARC *(in scope only)* |
| `/site-check anysite.com` | **Any site**, passive: TLS, headers, cookies, HTTPS redirect, SPF / DMARC. No probing, no scope needed |
| `/triage-logs /var/log/auth.log` | Attack and compromise analysis of logs |
| `/cve CVE-2024-6387` | Explain a CVE and check whether you're affected |
| `/threat-model` | STRIDE threat model with a data-flow diagram |
| `/incident what happened` | Guided incident response |

Claude picks the right subagent for the job: `appsec-reviewer`, `infra-hardener`, `network-auditor`, `incident-responder` or `threat-modeler`.

<details>
<summary><b>Using it on your other projects</b></summary>

Either keep this folder open and pass the project's path (`/sec-audit C:\code\myapp`), or copy `.claude/`, `.mcp.json`, `CLAUDE.md` and `scope.yaml` into the other project.
</details>

<details>
<summary><b>Built-in safety rails</b></summary>

Set in `.claude/settings.json`:

- Read-only scans run without prompts.
- Website and port checks ask first.
- Claude can't read `.env` or key files.
- Claude can't edit `scope.yaml`.
</details>

---

## 2. Standalone AI agent

Sign in once:

```bash
ant auth login        # or set ANTHROPIC_API_KEY
```

```bash
secpilot chat -w path/to/project                                   # interactive
secpilot ask "audit this project and write a report" -w path/to/project
secpilot ask "analyze /var/log/auth.log, anything compromised?" --report ir.md
```

In chat, `/save file.md` saves the last answer, `/reset` starts over and `/exit` quits.

- **Model:** `claude-opus-5-5`, with adaptive thinking at `--effort high`. Change it with `--model` or `SECPILOT_MODEL`; `low` and `medium` effort cost less.
- **Asks first:** it asks y/N before every website or port check. `--yes` auto-approves, and only for in-scope targets.
- **Read-only:** it can read workspace files to confirm findings, asks before reading anything outside, and never edits your code.
- **Reports:** Markdown reports go to `reports/`. It can also search the web for fresh advisories.

<details>
<summary><b>Notes on sign-in and declined requests</b></summary>

- If Claude Code later warns that its own `/login` is expiring, run `/login` there first. Otherwise Claude Code may switch to this API sign-in, which bills the Console organization.
- Server-side fallback is enabled. If the safety classifier declines a legitimate security request, the API retries on a fallback model automatically. If you still get declines for legitimate defensive work, see Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842).
</details>

---

## 3. Plain scanner (no AI, works in CI)

```bash
secpilot scan .                                  # secrets + code + deps + config + malware
secpilot malware path/to/site --recent-days 30   # malware hunt (+ recently changed files)
secpilot secrets .        # or: code . | deps . | config .
secpilot host                                    # hardening check of this machine
secpilot logs /var/log/nginx/access.log
secpilot cve CVE-2024-3094                       # or: secpilot cve "openssh 9.6"
secpilot dns yourdomain.com
secpilot web https://yourdomain.com              # in scope only
secpilot web anysite.com --public                # any site: passive, browser-level checks only
secpilot ports your.server.ip --ports 22,80,443,3306
```

**Output and CI:**

```bash
secpilot scan . --export report.html   # or .pdf .csv .json
secpilot scan . --json                 # machine-readable
secpilot scan . --fail-on high         # exit 1 on high or worse: use as a CI gate
```

See [`examples/ci/secpilot.yml`](examples/ci/secpilot.yml) for a ready-made GitHub Actions workflow. In VS Code, **Terminal → Run Task… → SecPilot: …** runs any of these with prompts.

---

## 🔎 Vulnerability scanner

```mermaid
flowchart LR
    A[Target<br/>IP / host / CIDR] --> B[Ports &<br/>services]
    B --> C[Versions → CVEs<br/>NVD + CISA KEV]
    C --> D[Risk + fix]
    D --> E[Report<br/>PDF / HTML / CSV / JSON]
```

```bash
secpilot vulnscan 192.168.1.10                       # one host, 42 common ports
secpilot vulnscan 192.168.1.0/24 --ports 22,80,443   # a whole subnet (max 256 hosts)
secpilot vulnscan 10.0.0.5-20 --export reports/scan.pdf
secpilot vulnscan myserver.example.com --nmap         # use nmap -sV if installed
secpilot vulnscan 192.168.1.10 --no-nvd               # offline: built-in CVE rules only
secpilot dashboard                                    # web dashboard at http://127.0.0.1:8787
```

**What it detects**

- **Known CVEs by version:** Apache 2.4.49 (CVE-2021-41773), the vsftpd 2.3.4 backdoor, regreSSHion in OpenSSH 8.5–9.7 (CVE-2024-6387), Heartbleed in OpenSSL 1.0.1–1.0.1f, Exim "Return of the WIZard". Anything else is matched live against NVD, with **CISA KEV "actively exploited"** flags.
- **End-of-life software:** PHP < 8.2, MySQL 5.x, OpenSSL 1.x, Apache 2.2.
- **Dangerous misconfigurations:** Redis, Docker API or Elasticsearch without authentication, anonymous FTP, Telnet, RDP / SMB / databases reachable from the network, TLS 1.0 / 1.1, untrusted certificates.

> [!TIP]
> **Practice safely first.** `python examples/vuln-lab.py` starts fake "vulnerable" services on your own machine. Then scan them:
> ```bash
> secpilot vulnscan 127.0.0.1 --ports 2222,2121,8080,33306,6379,9200,2375 --export reports/lab.html
> ```

<details>
<summary><b>Tips for accurate results</b></summary>

- Get a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) and set `NVD_API_KEY`. Lookups get about 10× faster. NVD results are cached for 24 h in `~/.cache/secpilot`.
- Version matching can't see **distro backports**. Ubuntu's `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` may already be patched; verify on the host with `apt changelog openssh-server | grep CVE-2024-6387`.
- Results show what's reachable *from where you run the scan*. Scan from outside your network to see the internet's view.
- It's a safe scanner: it reads banners and sends normal requests (HEAD /, PING, version). It never exploits anything or brute-forces.
</details>

---

## 🧪 Try it on the demo

[`examples/vulnerable-demo/`](examples/vulnerable-demo) is a **deliberately insecure** project with sample attack logs. Its keys are fake or published examples.

```bash
secpilot scan examples/vulnerable-demo
secpilot logs examples/vulnerable-demo/logs
```

Or, in Claude Code: `/sec-audit examples/vulnerable-demo`.

---

## 📁 Project layout

```
sec-pilot/
├── CLAUDE.md                  # security playbook Claude Code follows
├── scope.yaml                 # ← YOUR authorized targets
├── setup.ps1 / setup.sh       # install + write .mcp.json
├── .claude/
│   ├── settings.json          # permissions / safety rails
│   ├── agents/                # 5 specialist subagents
│   └── commands/              # 13 slash commands
├── .vscode/                   # recommended extensions + tasks
├── secpilot/
│   ├── __main__.py            # CLI
│   ├── agent.py               # standalone Claude agent
│   ├── mcp_server.py          # MCP server for Claude Code
│   ├── dashboard.py           # vulnerability scanner web dashboard
│   ├── export.py              # PDF / HTML / CSV / JSON reports
│   ├── scope.py               # authorization guard
│   └── tools/                 # secrets, code, deps, config, host, web,
│                              # network, logs, cve, vulnscan, malware
├── examples/                  # vulnerable demo, vuln-lab.py, CI workflow
├── tests/                     # python -m unittest discover -s tests
└── reports/                   # generated reports (gitignored)
```

## 🧩 Extending it

Add a check in `secpilot/tools/<name>.py` that returns `report(...)` (see `findings.py`). Then:

1. Register it in `secpilot/tools/__init__.py`; the standalone agent and CLI pick it up.
2. Add a `@server.tool()` wrapper in `secpilot/mcp_server.py`; Claude Code picks it up.
3. Add a test in `tests/test_tools.py` and run `python -m unittest discover -s tests`.

**Ideas:** Shodan / Censys lookups for your own IPs, AWS / Azure / GCP account audits via their SDKs (or `prowler`), Windows Event Log (EVTX) parsing, VirusTotal hash lookups, SBOM generation (`syft`), container image scanning (`trivy image`).

---

## ⚖️ Responsible use

> [!WARNING]
> SecPilot is for **defensive** work on systems you own or are authorized to assess. Scanning other people's systems without permission is illegal in most countries.

Pattern-based results are **leads, not proof**. Confirm them before acting, and never treat "no findings" as "secure".

## 📄 License

[MIT](LICENSE): free to use, change and share, with no warranty.
