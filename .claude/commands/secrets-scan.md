---
description: Find leaked secrets (API keys, tokens, passwords, private keys) in a folder
argument-hint: "[path]"
---
Run `scan_secrets` on "$ARGUMENTS" (if empty, use the current folder `.`). Then:
1. Group results by credential type and file. Never print the values.
2. For each real-looking secret: tell me exactly how to revoke/rotate it at the provider (AWS, GitHub, Stripe, etc.).
3. Check `git log --oneline -- <file>` to see if the file was ever committed; if yes, explain how to purge it
   from history (git filter-repo / BFG) and why rotation is still required.
4. Propose the safe replacement (env var / secret manager) and a .gitignore + pre-commit hook (gitleaks) setup.
