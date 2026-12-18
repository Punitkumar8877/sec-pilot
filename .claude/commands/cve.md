---
description: Explain a CVE / advisory and whether it affects me
argument-hint: "<CVE-ID | GHSA-ID | 'product version'>"
---
Run `lookup_vulnerability` for: $ARGUMENTS
Explain in plain language: what it is, who is affected (versions), CVSS, whether it is actively exploited
(CISA KEV) and EPSS likelihood. Then check this workspace (dependency manifests, Dockerfiles, configs) for the
affected product/version and tell me if I'm exposed, with the fix or mitigation.
