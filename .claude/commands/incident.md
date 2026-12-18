---
description: Guided incident response - I think something was hacked
argument-hint: "[what happened]"
---
I may have a security incident: $ARGUMENTS

Use the **incident-responder** subagent. Work step by step with me (NIST 800-61):
1. Ask only the essential questions (what system, what was seen, when, is it still happening?).
2. Tell me what evidence to collect first and give the exact read-only commands.
3. Analyze whatever logs I provide with `analyze_logs`.
4. Recommend containment steps with their business impact, then eradication and recovery.
5. Draft an incident report in `reports/incident-<date>.md` (timeline, impact, root cause, actions, lessons).
Stay calm and specific; state confidence levels.
