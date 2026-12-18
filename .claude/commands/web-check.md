---
description: Check a website/domain you own - TLS, headers, exposed files, ports, SPF/DMARC
argument-hint: "<domain or URL>"
---
Use the **network-auditor** subagent on: $ARGUMENTS
First confirm the host is in scope.yaml. If not, don't run the full check: offer `/site-check` (passive,
works on any site) instead, and tell me to add the host to scope.yaml myself if I own it or have written permission.
Run check_dns_email, check_website (https), and check_ports, then give me copy-paste fixes
(web server headers, DNS records, firewall rules) ordered by risk.
