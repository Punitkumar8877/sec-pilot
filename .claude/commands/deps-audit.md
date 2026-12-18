---
description: Check dependencies for known vulnerabilities and give an upgrade plan
argument-hint: "[path]"
---
Run `audit_dependencies` on "$ARGUMENTS" (if empty, use the current folder `.`).
For each critical/high result, run `lookup_vulnerability` on its CVE to check CISA KEV and EPSS, and grep the
code to see whether the vulnerable package/function is actually used.
Output a table: package, current -> fixed version, severity, exploited-in-the-wild?, used in code?, breaking-change risk.
Then give the exact upgrade commands (pip/npm/go/cargo) in a safe order, and flag unpinned dependencies.
