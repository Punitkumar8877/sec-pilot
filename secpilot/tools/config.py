"""Audit infrastructure/config files for insecure settings.

Covers: Dockerfile, docker-compose, Kubernetes manifests, Terraform (AWS/GCP/Azure),
sshd_config, nginx, GitHub Actions workflows.
For deeper IaC coverage also run `checkov -d .` or `trivy config .`.
"""

from __future__ import annotations

import os
import re

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

from ..findings import Finding, iter_files, read_text, rel, report


def _lines(text: str):
    return enumerate(text.splitlines(), 1)


# ---------------------------------------------------------------- Dockerfile
def audit_dockerfile(text: str, loc: str) -> list[Finding]:
    out: list[Finding] = []
    users = re.findall(r"(?im)^\s*USER\s+(\S+)", text)
    if not users or users[-1] in ("root", "0", "0:0"):
        out.append(Finding("medium", "Container runs as root", loc, "No non-root USER at the end of the Dockerfile.",
                           "Add `RUN useradd -r app` and `USER app` before CMD/ENTRYPOINT.", "docker-root"))
    for ln, line in _lines(text):
        s = line.strip()
        m = re.match(r"(?i)FROM\s+(?:--platform=\S+\s+)?(\S+)", s)
        if m:
            img = m.group(1)
            if img.lower() != "scratch" and "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                out.append(Finding("low", f"Base image not pinned: {img}", f"{loc}:{ln}", "",
                                   "Pin a specific tag (ideally a digest @sha256:...) for reproducible, reviewable builds.", "docker-latest"))
        if re.match(r"(?i)(ENV|ARG)\s+\S*(PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE)", s):
            out.append(Finding("high", "Secret passed via ENV/ARG", f"{loc}:{ln}", s[:120],
                               "ENV/ARG values are baked into image layers. Use BuildKit secrets (--mount=type=secret) or runtime env.", "docker-secret"))
        if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh", s):
            out.append(Finding("medium", "Remote script piped to shell", f"{loc}:{ln}", s[:120],
                               "Download, verify checksum/signature, then execute.", "docker-curl-sh"))
        if re.match(r"(?i)ADD\s+https?://", s):
            out.append(Finding("low", "ADD from remote URL", f"{loc}:{ln}", s[:120], "Use curl + checksum verification, or COPY.", "docker-add-url"))
        if re.search(r"chmod\s+(-R\s+)?777", s):
            out.append(Finding("medium", "World-writable permissions (777)", f"{loc}:{ln}", s[:120], "Use least-privilege permissions.", "docker-777"))
        if re.match(r"(?i)EXPOSE\s+.*\b22\b", s):
            out.append(Finding("medium", "SSH exposed from container", f"{loc}:{ln}", "", "Don't run sshd in containers; use `docker exec`/`kubectl exec`.", "docker-ssh"))
    return out


# ------------------------------------------------------------ docker-compose
RISKY_PORTS = {"5432": "PostgreSQL", "3306": "MySQL", "6379": "Redis", "27017": "MongoDB", "9200": "Elasticsearch",
               "11211": "Memcached", "2375": "Docker API", "5984": "CouchDB", "8086": "InfluxDB"}


def audit_compose(doc: dict, loc: str) -> list[Finding]:
    out: list[Finding] = []
    for name, svc in (doc.get("services") or {}).items():
        if not isinstance(svc, dict):
            continue
        where = f"{loc} (service {name})"
        if svc.get("privileged"):
            out.append(Finding("high", "Privileged container", where, "", "Remove `privileged: true`; add only the specific cap_add needed.", "compose-privileged"))
        if svc.get("network_mode") == "host":
            out.append(Finding("medium", "Host networking", where, "", "Use bridge networks and publish only needed ports.", "compose-hostnet"))
        for v in svc.get("volumes") or []:
            vs = v if isinstance(v, str) else str(v.get("source", ""))
            if "docker.sock" in vs:
                out.append(Finding("high", "Docker socket mounted", where, vs, "Mounting docker.sock = root on the host. Avoid it or use a socket proxy.", "compose-docker-sock"))
            elif vs.split(":")[0].rstrip("/") in ("", "/etc", "/root", "/var/run", "/proc", "/sys", "/boot", "/home") \
                    and vs.startswith("/") or vs.startswith(("/etc/", "/root/", "/proc/", "/sys/")):
                out.append(Finding("medium", "Sensitive host path mounted", where, vs, "Mount only the specific folders needed, read-only (:ro) where possible.", "compose-hostpath"))
        for p in svc.get("ports") or []:
            ps = str(p if not isinstance(p, dict) else p.get("published", ""))
            parts = ps.split(":")
            host_ip = parts[0] if len(parts) == 3 else ""
            container_port = parts[-1].split("/")[0]
            if container_port in RISKY_PORTS and host_ip not in ("127.0.0.1", "localhost"):
                out.append(Finding("medium", f"{RISKY_PORTS[container_port]} port published to all interfaces", where, ps,
                                   f"Bind to localhost (\"127.0.0.1:{container_port}:{container_port}\") or keep it on an internal network.", "compose-db-port"))
        env = svc.get("environment") or {}
        items = env.items() if isinstance(env, dict) else [(e.split("=", 1) + [""])[:2] for e in env]
        for k, v in items:
            if re.search(r"(?i)pass|secret|token|key", str(k)) and v and not str(v).startswith("${"):
                out.append(Finding("medium", f"Plain-text secret in environment: {k}", where, "",
                                   "Use an env_file excluded from git, `${VAR}` substitution, or Docker secrets.", "compose-env-secret"))
    return out


# --------------------------------------------------------------- Kubernetes
WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}


def _pod_spec(doc: dict) -> dict:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return ((spec.get("template") or {}).get("spec")) or {}


def audit_k8s(doc: dict, loc: str) -> list[Finding]:
    out: list[Finding] = []
    kind = doc.get("kind")
    name = (doc.get("metadata") or {}).get("name", "?")
    where = f"{loc} ({kind}/{name})"
    if kind in ("ClusterRoleBinding", "RoleBinding") and (doc.get("roleRef") or {}).get("name") == "cluster-admin":
        out.append(Finding("high", "Binding to cluster-admin", where, "", "Grant a narrowly scoped Role instead.", "k8s-cluster-admin"))
    if kind in ("Role", "ClusterRole"):
        for r in doc.get("rules") or []:
            if "*" in (r.get("verbs") or []) and "*" in (r.get("resources") or []):
                out.append(Finding("high", "Wildcard RBAC rule (*/*)", where, "", "List explicit resources and verbs.", "k8s-rbac-wildcard"))
    if kind == "Service" and (doc.get("spec") or {}).get("type") in ("LoadBalancer", "NodePort"):
        out.append(Finding("info", f"Service exposed externally ({doc['spec']['type']})", where, "", "Confirm this needs to be public; restrict with loadBalancerSourceRanges / NetworkPolicy.", "k8s-exposed"))
    if kind not in WORKLOAD_KINDS:
        return out
    ps = _pod_spec(doc)
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if ps.get(flag):
            out.append(Finding("high", f"{flag}: true", where, "", f"Remove {flag}; it breaks container isolation.", "k8s-host-ns"))
    for v in ps.get("volumes") or []:
        if "hostPath" in v:
            out.append(Finding("medium", f"hostPath volume: {v['hostPath'].get('path')}", where, "", "Avoid hostPath; use PVCs/configMaps.", "k8s-hostpath"))
    if ps.get("automountServiceAccountToken") is not False:
        out.append(Finding("low", "Service account token auto-mounted", where, "", "Set automountServiceAccountToken: false unless the app calls the K8s API.", "k8s-sa-token"))
    pod_sc = ps.get("securityContext") or {}
    for c in (ps.get("containers") or []) + (ps.get("initContainers") or []):
        cw = f"{where} container {c.get('name')}"
        sc = c.get("securityContext") or {}
        img = c.get("image", "")
        if img and ("@sha256" not in img) and (":" not in img.split("/")[-1] or img.endswith(":latest")):
            out.append(Finding("low", f"Image not pinned: {img}", cw, "", "Use an immutable tag or digest.", "k8s-latest"))
        if sc.get("privileged"):
            out.append(Finding("critical", "Privileged container", cw, "", "Remove privileged: true.", "k8s-privileged"))
        if sc.get("allowPrivilegeEscalation") is not False:
            out.append(Finding("medium", "allowPrivilegeEscalation not set to false", cw, "", "securityContext.allowPrivilegeEscalation: false", "k8s-priv-esc"))
        if not (sc.get("runAsNonRoot") or pod_sc.get("runAsNonRoot")) or sc.get("runAsUser") == 0:
            out.append(Finding("medium", "May run as root", cw, "", "securityContext.runAsNonRoot: true and runAsUser: 10001", "k8s-root"))
        if not sc.get("readOnlyRootFilesystem"):
            out.append(Finding("low", "Writable root filesystem", cw, "", "readOnlyRootFilesystem: true (mount emptyDir for /tmp).", "k8s-rofs"))
        caps = ((sc.get("capabilities") or {}).get("add")) or []
        bad = [x for x in caps if x in ("SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE", "SYS_MODULE")]
        if bad:
            out.append(Finding("high", f"Dangerous capabilities added: {bad}", cw, "", "Drop ALL and add back only what's needed.", "k8s-caps"))
        if not (c.get("resources") or {}).get("limits"):
            out.append(Finding("low", "No resource limits", cw, "", "Set CPU/memory limits to contain DoS / noisy neighbours.", "k8s-limits"))
        for e in c.get("env") or []:
            if re.search(r"(?i)pass|secret|token|key", e.get("name", "")) and "value" in e:
                out.append(Finding("high", f"Secret in plain env var: {e['name']}", cw, "", "Use valueFrom.secretKeyRef (and an external secret manager).", "k8s-env-secret"))
    return out


# ---------------------------------------------------------------- Terraform
TF_RULES = [
    (r"cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"", "medium", "Ingress/egress open to the whole internet (0.0.0.0/0)", "Restrict CIDRs; never open SSH(22)/RDP(3389)/DBs to 0.0.0.0/0.", "tf-open-cidr"),
    (r"source_address_prefix\s*=\s*\"(\*|0\.0\.0\.0/0|Internet)\"", "medium", "Azure NSG rule open to the internet", "Restrict source_address_prefix.", "tf-azure-nsg"),
    (r"source_ranges\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"", "medium", "GCP firewall open to the internet", "Restrict source_ranges.", "tf-gcp-fw"),
    (r"acl\s*=\s*\"public-read(-write)?\"", "high", "Public S3 bucket ACL", "Use private ACL + aws_s3_bucket_public_access_block.", "tf-s3-public"),
    (r"block_public_(acls|policy)\s*=\s*false", "high", "S3 public access block disabled", "Set all block_public_* to true.", "tf-s3-pab"),
    (r"publicly_accessible\s*=\s*true", "high", "Publicly accessible database", "Set publicly_accessible = false; access via private subnet/VPN.", "tf-rds-public"),
    (r"(storage_encrypted|encrypted)\s*=\s*false", "medium", "Encryption at rest disabled", "Enable encryption (KMS).", "tf-encryption"),
    (r"\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\]", "high", "IAM policy allows all actions (*)", "Grant least-privilege actions.", "tf-iam-star"),
    (r"\"Principal\"\s*:\s*\"\*\"|identifiers\s*=\s*\[\s*\"\*\"\s*\]", "high", "Resource policy open to any principal (*)", "Restrict principals / add conditions.", "tf-principal-star"),
    (r"enable_logging\s*=\s*false|logging\s*=\s*false", "low", "Logging disabled", "Enable access/audit logging.", "tf-logging"),
    (r"skip_final_snapshot\s*=\s*true", "low", "No final DB snapshot", "Set skip_final_snapshot = false for production.", "tf-snapshot"),
    (r"http_tokens\s*=\s*\"optional\"", "medium", "EC2 IMDSv1 allowed", "Set metadata_options http_tokens = \"required\" (IMDSv2).", "tf-imdsv1"),
    (r"(password|secret|access_key|secret_key)\s*=\s*\"[^\"$]{6,}\"", "high", "Hard-coded credential in Terraform", "Use variables marked sensitive + a secret manager.", "tf-secret"),
    (r"min_tls_version\s*=\s*\"(TLS1_0|TLS1_1)\"|ssl_policy\s*=\s*\"ELBSecurityPolicy-2016-08\"", "medium", "Outdated TLS policy", "Require TLS 1.2+.", "tf-tls"),
]


def audit_terraform(text: str, loc: str) -> list[Finding]:
    out = []
    for ln, line in _lines(text):
        if line.strip().startswith(("#", "//")):
            continue
        for rx, sev, title, fix, rid in TF_RULES:
            if re.search(rx, line):
                out.append(Finding(sev, title, f"{loc}:{ln}", line.strip()[:150], fix, rid))
    return out


# --------------------------------------------------------------- sshd_config
def audit_sshd(text: str, loc: str) -> list[Finding]:
    out = []
    opts = {}
    for ln, line in _lines(text):
        s = line.split("#")[0].strip()
        if not s or s.lower().startswith("match "):
            if s.lower().startswith("match "):
                break  # only evaluate global section
            continue
        parts = s.split(None, 1)
        if len(parts) == 2:
            opts.setdefault(parts[0].lower(), (parts[1].strip().lower(), ln))

    def chk(key, bad, sev, title, fix, default=None):
        val, ln = opts.get(key, (default, 0))
        if val is not None and val in bad:
            out.append(Finding(sev, title, f"{loc}:{ln}" if ln else f"{loc} (default)", f"{key} {val}", fix, "ssh-" + key))

    chk("permitrootlogin", {"yes"}, "high", "Root login over SSH allowed", "PermitRootLogin no", None)
    chk("passwordauthentication", {"yes"}, "medium", "SSH password authentication enabled", "PasswordAuthentication no (use keys) + fail2ban", "yes")
    chk("permitemptypasswords", {"yes"}, "critical", "Empty SSH passwords allowed", "PermitEmptyPasswords no")
    chk("protocol", {"1", "1,2", "2,1"}, "critical", "SSH protocol 1 enabled", "Protocol 2")
    chk("x11forwarding", {"yes"}, "low", "X11 forwarding enabled", "X11Forwarding no")
    chk("permituserenvironment", {"yes"}, "medium", "PermitUserEnvironment enabled", "PermitUserEnvironment no")
    val, ln = opts.get("maxauthtries", ("6", 0))
    if val.isdigit() and int(val) > 4:
        out.append(Finding("low", f"MaxAuthTries is {val}", f"{loc}:{ln}" if ln else f"{loc} (default)", "", "MaxAuthTries 3", "ssh-maxauthtries"))
    return out


# ---------------------------------------------------------------------- nginx
def audit_nginx(text: str, loc: str) -> list[Finding]:
    out = []
    if not re.search(r"server_tokens\s+off", text):
        out.append(Finding("low", "nginx version disclosed (server_tokens not off)", loc, "", "server_tokens off;", "nginx-tokens"))
    for ln, line in _lines(text):
        s = line.strip()
        if re.search(r"ssl_protocols[^;]*\b(SSLv3|TLSv1|TLSv1\.1)\b(?!\.)", s) and not re.search(r"ssl_protocols\s+TLSv1\.[23]", s):
            out.append(Finding("high", "Outdated TLS protocols enabled", f"{loc}:{ln}", s, "ssl_protocols TLSv1.2 TLSv1.3;", "nginx-tls"))
        if re.search(r"autoindex\s+on", s):
            out.append(Finding("medium", "Directory listing enabled", f"{loc}:{ln}", s, "autoindex off;", "nginx-autoindex"))
    if "ssl_certificate" in text and "Strict-Transport-Security" not in text:
        out.append(Finding("medium", "HTTPS server without HSTS header", loc, "", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', "nginx-hsts"))
    return out


# ------------------------------------------------------------ GitHub Actions
def audit_gha(text: str, loc: str) -> list[Finding]:
    out = []
    if "pull_request_target" in text and re.search(r"ref:\s*['\"]?\$\{\{\s*github\.event\.pull_request\.head", text):
        out.append(Finding("critical", "pull_request_target checks out untrusted PR code", loc, "",
                           "Untrusted forks can run code with secrets. Use pull_request, or never check out/execute the head ref.", "gha-prt"))
    for ln, line in _lines(text):
        s = line.strip()
        if re.search(r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|head_commit)\.(title|body|message)|head_ref)", s):
            out.append(Finding("high", "Script injection via untrusted GitHub context", f"{loc}:{ln}", s[:150],
                               "Pass the value through an env: variable and quote it (\"$TITLE\") instead of inline ${{ }}.", "gha-injection"))
        m = re.search(r"uses:\s*([\w\-./]+)@([\w.\-]+)", s)
        if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)) and not m.group(1).startswith(("actions/", "github/", "./")):
            out.append(Finding("low", f"Third-party action pinned to tag, not SHA: {m.group(1)}@{m.group(2)}", f"{loc}:{ln}", "",
                               "Pin third-party actions to a full commit SHA (tags can be moved).", "gha-pin"))
        if re.search(r"permissions:\s*write-all", s):
            out.append(Finding("medium", "Workflow token has write-all permissions", f"{loc}:{ln}", "", "Set least-privilege `permissions:` (e.g. contents: read).", "gha-perms"))
    return out


# ----------------------------------------------------------------- dispatcher
def audit_config(path: str = ".") -> dict:
    """Audit Docker/K8s/Terraform/SSH/nginx/GitHub Actions files under path."""
    root = os.path.abspath(path)
    findings: list[Finding] = []
    checked: dict[str, int] = {}

    def bump(k):
        checked[k] = checked.get(k, 0) + 1

    for fp in iter_files(root):
        base = os.path.basename(fp).lower()
        ext = os.path.splitext(base)[1]
        loc = rel(fp, root)
        norm = fp.replace(os.sep, "/")
        if base == "dockerfile" or base.startswith("dockerfile.") or base.endswith(".dockerfile"):
            text = read_text(fp) or ""
            findings += audit_dockerfile(text, loc); bump("dockerfile")
        elif ext == ".tf":
            findings += audit_terraform(read_text(fp) or "", loc); bump("terraform")
        elif base in ("sshd_config",) or base.endswith("sshd_config"):
            findings += audit_sshd(read_text(fp) or "", loc); bump("sshd")
        elif base == "nginx.conf" or (ext == ".conf" and "nginx" in norm):
            findings += audit_nginx(read_text(fp) or "", loc); bump("nginx")
        elif ext in (".yml", ".yaml"):
            text = read_text(fp) or ""
            if "/.github/workflows/" in norm:
                findings += audit_gha(text, loc); bump("github-actions")
                continue
            if yaml is None:
                continue
            try:
                docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
            except Exception:
                continue
            for d in docs:
                if "services" in d and ("compose" in base or "version" in d or isinstance(d.get("services"), dict)) and "apiVersion" not in d:
                    findings += audit_compose(d, loc); bump("docker-compose")
                elif "apiVersion" in d and "kind" in d:
                    findings += audit_k8s(d, loc); bump("kubernetes")
    tip = "For deeper IaC/cloud coverage also run `checkov -d .`, `trivy config .`, or `prowler` (AWS/Azure/GCP accounts)."
    return report("audit_config", root, findings, files_checked=checked, tip=tip)
