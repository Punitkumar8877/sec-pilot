---
description: Hardening review of infrastructure config (Docker, K8s, Terraform, SSH, nginx, CI) or this machine
argument-hint: "[path | 'host' for this machine]"
---
If "$ARGUMENTS" is "host", run `audit_local_host` and produce an OS hardening plan for this machine.
Otherwise use the **infra-hardener** subagent on "$ARGUMENTS" (if empty, use the current folder `.`).
Give fixes as ready-to-apply diffs/commands, explain what each could break, and do not change any live system.
