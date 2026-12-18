---
description: Network vulnerability scan of an IP / host / range you own (ports, services, CVEs, misconfigurations)
argument-hint: "<ip | hostname | CIDR | range> [ports]"
---
Run a vulnerability scan of: $ARGUMENTS

1. Check the target is in scope.yaml. If not, stop and ask me to confirm I own it and to add it myself.
2. Run `scan_vulnerabilities` (NVD lookup on). If I gave ports, pass them.
3. For every critical/high CVE, run `lookup_vulnerability` to confirm CVSS, CISA KEV and EPSS.
4. Remember version matching can't see distro backports: for OS-packaged services (e.g. "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
   tell me how to verify on the host (`apt changelog openssh-server | grep CVE-...`).
5. Show: services table (host, port, service, version, risk), then findings ordered by risk with exact fixes
   (upgrade commands, config lines, firewall rules), then a "fix first" list of the top 5.
6. Save the full report with `python -m secpilot vulnscan <target> --export reports/vulnscan-<target>-<date>.html`
   (same target and ports) and tell me the path.
