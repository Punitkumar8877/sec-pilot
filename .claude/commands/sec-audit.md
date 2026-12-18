---
description: Full security audit of a project folder (code, secrets, dependencies, infra config) with a saved report
argument-hint: "[path, default: current folder]"
---
Run a full defensive security audit of: "$ARGUMENTS" (if empty, use the current folder `.`)

1. In parallel, delegate to subagents:
   - **appsec-reviewer**: code, secrets and dependencies in that path
   - **infra-hardener**: Dockerfiles, compose, Kubernetes, Terraform, CI workflows, server configs in that path
   - **threat-modeler**: a short STRIDE model of the app (top 10 threats only)
2. Merge the results, remove duplicates and false positives, and re-check anything critical yourself by reading the file.
3. Write `reports/audit-<folder-name>-<YYYY-MM-DD>.md` with: executive summary (5 lines, non-technical),
   risk table (severity, title, location), detailed findings with fixes, and a remediation plan
   (fix today / this week / this quarter).
4. In chat, show the summary and the top 5 fixes, then ask whether I want you to apply the code fixes.
