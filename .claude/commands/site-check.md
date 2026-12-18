---
description: Passive check of ANY website (no scope needed) - TLS, headers, cookies, HTTPS redirect, SPF/DMARC
argument-hint: "<domain or URL>"
---
Run a passive, browser-level security check on: $ARGUMENTS

1. Run `check_website_public` on the https URL and `check_dns_email` on the domain. Run them in parallel.
2. Do NOT run check_website, check_ports or scan_vulnerabilities here, and do not probe any other paths,
   unless the host is already in scope.yaml. Those send traffic a normal visitor would not.
3. Report in plain language, ordered by risk: what is good, what is missing, and why it matters for
   visitors (e.g. email spoofing, clickjacking, cookie theft).
4. If it is a site I own or manage, give copy-paste fixes (headers for .htaccess / nginx, DNS records).
   If it is someone else's site, just summarise; and if they want the deeper checks (exposed files, ports),
   remind me they need to be the owner or give written permission, and that I add the site to scope.yaml myself.
