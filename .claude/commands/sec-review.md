---
description: Security review of uncommitted changes or a branch diff (pre-commit / PR review)
argument-hint: "[base branch, default: staged+unstaged changes]"
---
Review the code changes for security issues.

- If "$ARGUMENTS" names a branch, use `git diff $ARGUMENTS...HEAD`; otherwise use `git diff HEAD` (staged + unstaged).
- Run `scan_secrets` and `scan_code` on the changed files only.
- Review the diff manually for: injection, broken access control / missing auth checks on new endpoints,
  unsafe deserialization, SSRF, secrets, insecure defaults, missing input validation, dangerous new dependencies.
- Report only issues introduced or touched by this diff, as: [SEVERITY] title - file:line, why, fix (diff).
- Finish with a verdict: ✅ safe to merge / ⚠️ merge after fixes / ⛔ block.
