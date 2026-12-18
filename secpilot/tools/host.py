"""Read-only hardening check of THIS machine (Linux, macOS, Windows).

Never changes anything. Some checks need admin/root to read files; those are
reported as 'info' instead of failing.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import stat
import subprocess

from ..findings import Finding, report
from .config import audit_sshd


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    if not shutil.which(cmd[0]):
        return 127, ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:
        return 1, str(e)


RISKY_LISTEN = {"21": "FTP", "23": "Telnet", "445": "SMB", "3389": "RDP", "5900": "VNC", "6379": "Redis",
                "27017": "MongoDB", "9200": "Elasticsearch", "11211": "Memcached", "2375": "Docker API",
                "3306": "MySQL", "5432": "PostgreSQL"}


def _listening_findings(text: str) -> tuple[list[Finding], list[str]]:
    out, ports = [], []
    for line in text.splitlines():
        m = re.search(r"(0\.0\.0\.0|\*|\[::\]|::):(\d+)\s", line + " ")
        if not m:
            continue
        port = m.group(2)
        if port in ports:
            continue
        ports.append(port)
        if port in RISKY_LISTEN:
            out.append(Finding("high" if port in ("23", "2375", "6379", "27017", "9200", "11211") else "medium",
                               f"{RISKY_LISTEN[port]} listening on all interfaces (port {port})", f"0.0.0.0:{port}", line.strip()[:150],
                               "Bind it to 127.0.0.1 or restrict with the firewall; make sure auth is enabled.", "host-listen"))
    return out, ports


def _linux() -> tuple[list[Finding], dict]:
    f: list[Finding] = []
    info: dict = {}
    # SSH daemon
    if os.path.exists("/etc/ssh/sshd_config"):
        try:
            with open("/etc/ssh/sshd_config", encoding="utf-8", errors="replace") as fh:
                f += audit_sshd(fh.read(), "/etc/ssh/sshd_config")
        except PermissionError:
            f.append(Finding("info", "Cannot read sshd_config (run as root for this check)", "/etc/ssh/sshd_config"))
    # Firewall
    rc, out = _run(["ufw", "status"])
    if rc == 0 and "inactive" in out.lower():
        f.append(Finding("high", "UFW firewall is inactive", "ufw", "", "sudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw enable", "host-fw"))
    elif rc == 127:
        rc2, out2 = _run(["nft", "list", "ruleset"])
        rc3, out3 = _run(["iptables", "-S"])
        if rc2 == 0 and out2.strip():
            info["firewall"] = "nftables rules present"
        elif rc3 == 0 and len(out3.strip().splitlines()) > 3:
            info["firewall"] = "iptables rules present"
        elif rc2 != 0 and rc3 != 0:
            f.append(Finding("info", "Could not read firewall state (needs root, or no ufw/nft/iptables)", "firewall"))
        else:
            f.append(Finding("medium", "No host firewall rules found", "firewall", "", "Enable ufw/firewalld/nftables with default-deny inbound.", "host-fw"))
    else:
        info["firewall"] = out.strip().splitlines()[0] if out.strip() else "unknown"
    # Listening ports
    rc, out = _run(["ss", "-tulnH"])
    if rc != 0:
        rc, out = _run(["netstat", "-tuln"])
    if rc == 0:
        lf, ports = _listening_findings(out)
        f += lf
        info["listening_on_all_interfaces"] = ports
    # UID 0 accounts
    try:
        with open("/etc/passwd", encoding="utf-8") as fh:
            roots = [ln.split(":")[0] for ln in fh if ln.count(":") >= 3 and ln.split(":")[2] == "0"]
        if len(roots) > 1:
            f.append(Finding("critical", f"Multiple UID 0 accounts: {roots}", "/etc/passwd", "", "Only root should have UID 0.", "host-uid0"))
    except OSError:
        pass
    # Sensitive file permissions
    for p, maxmode in (("/etc/shadow", 0o640), ("/etc/gshadow", 0o640), ("/etc/ssh/sshd_config", 0o644)):
        try:
            m = stat.S_IMODE(os.stat(p).st_mode)
            if m & ~maxmode:
                f.append(Finding("high", f"{p} permissions too open ({oct(m)})", p, "", f"chmod {oct(maxmode)[2:]} {p}", "host-perms"))
        except OSError:
            pass
    home_ssh = os.path.expanduser("~/.ssh")
    if os.path.isdir(home_ssh):
        for fn in os.listdir(home_ssh):
            fp = os.path.join(home_ssh, fn)
            if fn.startswith("id_") and not fn.endswith(".pub"):
                m = stat.S_IMODE(os.stat(fp).st_mode)
                if m & 0o077:
                    f.append(Finding("high", f"Private key readable by others ({oct(m)})", fp, "", f"chmod 600 {fp}", "host-sshkey"))
    # Automatic security updates
    if shutil.which("apt-get"):
        if not os.path.exists("/etc/apt/apt.conf.d/20auto-upgrades"):
            f.append(Finding("medium", "Automatic security updates not configured", "apt", "", "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades", "host-autoupdate"))
        rc, out = _run(["apt", "list", "--upgradable"], timeout=60)
        if rc == 0:
            n = max(0, len([ln for ln in out.splitlines() if "/" in ln and "upgradable" in ln]))
            info["upgradable_packages"] = n
            if n:
                sec = len([ln for ln in out.splitlines() if "-security" in ln])
                f.append(Finding("high" if sec else "low", f"{n} packages can be upgraded ({sec} from security repo)", "apt", "", "sudo apt update && sudo apt upgrade", "host-updates"))
    elif shutil.which("dnf"):
        rc, out = _run(["dnf", "-q", "updateinfo", "list", "--security"], timeout=90)
        if rc == 0 and out.strip():
            f.append(Finding("high", f"{len(out.strip().splitlines())} security updates pending", "dnf", "", "sudo dnf upgrade --security", "host-updates"))
    # fail2ban / auditd presence
    if os.path.exists("/etc/ssh/sshd_config") and not shutil.which("fail2ban-client"):
        f.append(Finding("low", "fail2ban not installed (SSH brute-force protection)", "fail2ban", "", "sudo apt install fail2ban", "host-fail2ban"))
    if not shutil.which("auditctl"):
        f.append(Finding("info", "auditd not installed (no kernel audit trail)", "auditd", "", "Consider installing auditd for incident forensics.", "host-auditd"))
    if shutil.which("lynis"):
        info["tip"] = "lynis is installed: run `sudo lynis audit system` for 200+ more checks."
    else:
        info["tip"] = "Install lynis (`sudo apt install lynis`) and run `sudo lynis audit system` for a deeper audit."
    return f, info


def _macos() -> tuple[list[Finding], dict]:
    f: list[Finding] = []
    rc, out = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"])
    if rc == 0 and "disabled" in out.lower():
        f.append(Finding("medium", "macOS application firewall disabled", "System Settings > Network > Firewall", "", "Turn the firewall on.", "mac-fw"))
    rc, out = _run(["fdesetup", "status"])
    if rc == 0 and "off" in out.lower():
        f.append(Finding("high", "FileVault disk encryption is off", "FileVault", "", "Enable FileVault in System Settings > Privacy & Security.", "mac-filevault"))
    rc, out = _run(["spctl", "--status"])
    if rc == 0 and "disabled" in out.lower():
        f.append(Finding("high", "Gatekeeper disabled", "spctl", "", "sudo spctl --master-enable", "mac-gatekeeper"))
    rc, out = _run(["csrutil", "status"])
    if rc == 0 and "disabled" in out.lower():
        f.append(Finding("high", "System Integrity Protection disabled", "csrutil", "", "Re-enable SIP from Recovery mode: csrutil enable", "mac-sip"))
    rc, out = _run(["netstat", "-an", "-p", "tcp"])
    if rc == 0:
        lf, _ = _listening_findings("\n".join(ln.replace("*.", "0.0.0.0:") for ln in out.splitlines() if "LISTEN" in ln))
        f += lf
    return f, {}


def _windows() -> tuple[list[Finding], dict]:
    f: list[Finding] = []
    rc, out = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if rc == 0 and re.search(r"State\s+OFF", out, re.I):
        f.append(Finding("high", "Windows Firewall is OFF for at least one profile", "netsh advfirewall", "", "netsh advfirewall set allprofiles state on", "win-fw"))
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if ps:
        rc, out = _run([ps, "-NoProfile", "-Command", "(Get-MpComputerStatus).RealTimeProtectionEnabled"])
        if rc == 0 and "false" in out.lower():
            f.append(Finding("high", "Microsoft Defender real-time protection is off", "Defender", "", "Turn on real-time protection.", "win-defender"))
        rc, out = _run([ps, "-NoProfile", "-Command", "(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus"])
        if rc == 0 and out.strip().lower() in ("off", "0"):
            f.append(Finding("medium", "BitLocker is off on the system drive", "BitLocker", "", "Enable BitLocker.", "win-bitlocker"))
        rc, out = _run([ps, "-NoProfile", "-Command", "(Get-SmbServerConfiguration).EnableSMB1Protocol"])
        if rc == 0 and "true" in out.lower():
            f.append(Finding("high", "SMBv1 enabled", "SMB", "", "Set-SmbServerConfiguration -EnableSMB1Protocol $false", "win-smb1"))
    rc, out = _run(["netstat", "-an"])
    if rc == 0:
        lf, _ = _listening_findings("\n".join(ln for ln in out.splitlines() if "LISTENING" in ln))
        f += lf
    return f, {}


def audit_local_host() -> dict:
    """Read-only security posture check of the machine this runs on."""
    system = platform.system()
    if system == "Linux":
        f, info = _linux()
    elif system == "Darwin":
        f, info = _macos()
    elif system == "Windows":
        f, info = _windows()
    else:
        f, info = [Finding("info", f"Unsupported OS: {system}")], {}
    return report("audit_local_host", f"{platform.node()} ({system} {platform.release()})", f,
                  running_as_admin=(os.geteuid() == 0) if hasattr(os, "geteuid") else None, **info)
