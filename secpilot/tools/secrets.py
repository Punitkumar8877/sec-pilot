"""Find leaked credentials (API keys, tokens, private keys, passwords) in files.

Secret values are always MASKED in output so they never end up in chat logs.
For full git-history scanning, also run `gitleaks detect` or `trufflehog git`.
"""

from __future__ import annotations

import math
import os
import re

from ..findings import Finding, iter_files, read_text, rel, report

# (rule id, severity, description, regex)
RULES: list[tuple[str, str, str, re.Pattern]] = [
    ("private-key", "critical", "Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key", "critical", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("aws-secret-key", "critical", "AWS secret access key", re.compile(r"(?i)aws.{0,25}(?:secret|private).{0,25}['\"=:\s]([0-9a-zA-Z/+]{40})\b")),
    ("github-token", "critical", "GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("gitlab-token", "critical", "GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic-key", "critical", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", "critical", "OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("stripe-key", "critical", "Stripe live key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}")),
    ("google-api-key", "high", "Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack-token", "high", "Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("slack-webhook", "high", "Slack webhook URL", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("twilio-key", "high", "Twilio API key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("sendgrid-key", "high", "SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("npm-token", "high", "npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("azure-conn", "high", "Azure storage connection string", re.compile(r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("db-url-creds", "high", "Database/service URL with embedded password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+")),
    ("jwt", "medium", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
]

GENERIC = re.compile(
    r"(?i)\b([a-z0-9_\-.]*(?:password|passwd|pwd|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|token|client[_\-]?secret)[a-z0-9_\-.]*)"
    r"\s*[:=]\s*['\"]?([^\s'\"#,;]{8,})"
)
PLACEHOLDERS = re.compile(
    r"(?i)^(\$\{.*\}|\$[A-Z_]+|<.*>|\{\{.*\}\}|x{4,}|\*{4,}|changeme|change_me|password|example|your[_\-]?.*|"
    r"dummy|test|sample|placeholder|redacted|none|null|true|false|process\.env.*|os\.environ.*|getenv.*|env\(.*)$"
)
TEXT_EXTS = None  # scan every non-binary file
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "cargo.lock", "go.sum", "composer.lock"}


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in counts.values())


def mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "***"
    return f"{value[:4]}***{value[-2:]} (len {len(value)})"


def _gitignored_env_check(root: str) -> list[Finding]:
    out: list[Finding] = []
    if not os.path.isdir(root):
        return out
    envs = [f for f in os.listdir(root) if f == ".env" or (f.startswith(".env.") and not f.endswith((".example", ".sample", ".template")))]
    if not envs:
        return out
    gi = os.path.join(root, ".gitignore")
    ignored = read_text(gi) or "" if os.path.exists(gi) else ""
    for e in envs:
        if not re.search(r"(?m)^\s*/?\.env(\*|\..*)?\s*$|^\s*\*\.env\s*$", ignored):
            out.append(Finding("high", f"{e} is not listed in .gitignore", e,
                               "Environment files usually hold secrets and get committed by accident.",
                               "Add `.env*` (and `!.env.example`) to .gitignore; commit only a .env.example with dummy values.",
                               "secrets-gitignore"))
    return out


def scan_secrets(path: str = ".", max_findings: int = 200) -> dict:
    """Scan a file or folder for hard-coded secrets."""
    root = os.path.abspath(path)
    findings: list[Finding] = _gitignored_env_check(root)
    files = 0
    for fp in iter_files(root, TEXT_EXTS):
        if os.path.basename(fp).lower() in SKIP_FILES:
            continue
        text = read_text(fp)
        if text is None:
            continue
        files += 1
        for ln, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000:
                line = line[:5000]
            hit = False
            for rid, sev, desc, rx in RULES:
                m = rx.search(line)
                if m:
                    val = m.group(1) if m.groups() else m.group(0)
                    findings.append(Finding(sev, f"{desc} found", f"{rel(fp, root)}:{ln}",
                                            f"value: {mask(val)}",
                                            "Revoke/rotate this credential NOW, remove it from the code and git history "
                                            "(git filter-repo or BFG), then load it from an env var or secret manager.",
                                            rid))
                    hit = True
                    break
            if hit:
                continue
            m = GENERIC.search(line)
            if m:
                key, val = m.group(1), m.group(2)
                if PLACEHOLDERS.match(val) or _entropy(val) < 3.0 or val.lower() in key.lower():
                    continue
                if re.match(r"^[A-Za-z_][\w.]*\(", val) or re.match(r"^[a-z_]+\.[a-z_.]+$", val) or val.startswith(("/", "./", "~/", "http")):
                    continue  # looks like code: func() or obj.attr
                findings.append(Finding("medium", f"Possible hard-coded secret in '{key}'", f"{rel(fp, root)}:{ln}",
                                        f"value: {mask(val)} (entropy {_entropy(val):.1f})",
                                        "If real, move it to an environment variable / secret manager and rotate it.",
                                        "generic-secret"))
            if len(findings) >= max_findings:
                break
        if len(findings) >= max_findings:
            break
    return report("scan_secrets", root, findings, files_scanned=files,
                  note="Values are masked. Also scan git history with `gitleaks detect` - deleted secrets still live there.")
