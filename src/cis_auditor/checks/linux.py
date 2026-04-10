"""CIS-aligned security checks for Linux (Debian/Ubuntu and RHEL/Fedora families)."""
from __future__ import annotations

import glob
import os
import re
import stat

from cis_auditor.checks.base import BaseCheck, CheckResult, Severity, Status, run_cmd, read_file


# ── SSH config helper ─────────────────────────────────────────────────────────

def _read_ssh_config() -> str | None:
    """Return concatenated sshd_config content with drop-ins appended (last-wins semantics)."""
    main = read_file("/etc/ssh/sshd_config")
    if main is None:
        return None
    parts: list[str] = [main]
    for drop_in in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
        content = read_file(drop_in)
        if content:
            parts.append(content)
    return "\n".join(parts)


# ── LIN-001 ───────────────────────────────────────────────────────────────────

class DiskEncryption(BaseCheck):
    check_id = "LIN-001"
    title = "LUKS Disk Encryption Present"
    severity = Severity.CRITICAL
    description = "At least one block device should be LUKS-encrypted to protect data at rest."
    remediation = (
        "Full-disk encryption must be set up at install time. For new deployments, "
        "use the 'Encrypt' option in your distribution's installer."
    )

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(["lsblk", "-o", "NAME,TYPE", "--noheadings"])
        if "crypt" in out:
            return Status.PASS, "LUKS crypt device detected via lsblk"
        # Second check via dmsetup
        rc, out2, _ = run_cmd(["dmsetup", "ls", "--target", "crypt"])
        if rc == 0 and out2 and "No devices found" not in out2:
            return Status.PASS, f"dm-crypt devices active: {out2}"
        return Status.FAIL, "No LUKS/dm-crypt devices detected — disk may be unencrypted"


# ── LIN-002 ───────────────────────────────────────────────────────────────────

class FirewallEnabled(BaseCheck):
    check_id = "LIN-002"
    title = "Host Firewall Active"
    severity = Severity.HIGH
    description = "UFW, firewalld, or iptables must be active to control inbound network traffic."
    remediation = (
        "Ubuntu/Debian: sudo ufw enable | "
        "RHEL/Fedora: sudo systemctl enable --now firewalld"
    )

    def execute(self) -> tuple[Status, str]:
        # Check UFW
        rc, out, _ = run_cmd(["ufw", "status"])
        if rc == 0 and "active" in out.lower():
            return Status.PASS, f"UFW is active: {out.splitlines()[0]}"

        # Check firewalld
        rc2, out2, _ = run_cmd(["firewall-cmd", "--state"])
        if rc2 == 0 and "running" in out2.lower():
            return Status.PASS, "firewalld is running"

        # Check iptables has non-trivial rules
        rc3, out3, _ = run_cmd(["iptables", "-L", "-n", "--line-numbers"])
        if rc3 == 0:
            rule_lines = [
                l for l in out3.splitlines()
                if l.strip()
                and not l.startswith("Chain")
                and not l.startswith("target")
            ]
            if len(rule_lines) > 0:
                return Status.PASS, f"iptables rules present ({len(rule_lines)} rules)"

        return Status.FAIL, "No active firewall detected (UFW, firewalld, or iptables)"


# ── LIN-003 ───────────────────────────────────────────────────────────────────

class SSHRootLoginDisabled(BaseCheck):
    check_id = "LIN-003"
    title = "SSH Root Login Disabled"
    severity = Severity.CRITICAL
    description = "Direct root login via SSH allows brute-force attacks against the highest-privilege account."
    remediation = (
        "In /etc/ssh/sshd_config set: PermitRootLogin no | "
        "Then: sudo systemctl restart sshd"
    )

    def execute(self) -> tuple[Status, str]:
        content = _read_ssh_config()
        if content is None:
            return Status.SKIP, "/etc/ssh/sshd_config not readable — SSH may not be installed"

        match = re.search(r"^\s*PermitRootLogin\s+(\S+)", content, re.MULTILINE | re.IGNORECASE)
        if not match:
            return Status.FAIL, "PermitRootLogin not explicitly set (defaults vary by distro)"
        value = match.group(1).lower()
        if value in ("no", "prohibit-password", "forced-commands-only"):
            return Status.PASS, f"PermitRootLogin = {value}"
        return Status.FAIL, f"PermitRootLogin = {value} (should be 'no')"


# ── LIN-004 ───────────────────────────────────────────────────────────────────

class SSHPasswordAuthDisabled(BaseCheck):
    check_id = "LIN-004"
    title = "SSH Password Authentication Disabled"
    severity = Severity.HIGH
    description = "Key-based authentication is significantly stronger than passwords for SSH."
    remediation = (
        "In /etc/ssh/sshd_config set: PasswordAuthentication no | "
        "Ensure all users have authorised SSH keys before disabling."
    )

    def execute(self) -> tuple[Status, str]:
        content = _read_ssh_config()
        if content is None:
            return Status.SKIP, "/etc/ssh/sshd_config not readable"

        match = re.search(r"^\s*PasswordAuthentication\s+(\S+)", content, re.MULTILINE | re.IGNORECASE)
        if not match:
            return Status.FAIL, "PasswordAuthentication not explicitly set"
        value = match.group(1).lower()
        ok = value == "no"
        return (Status.PASS if ok else Status.FAIL), f"PasswordAuthentication = {value}"


# ── LIN-005 ───────────────────────────────────────────────────────────────────

class AuditdRunning(BaseCheck):
    check_id = "LIN-005"
    title = "Audit Daemon (auditd) Running"
    severity = Severity.HIGH
    description = "auditd provides kernel-level event logging for security monitoring and forensics."
    remediation = (
        "Install and enable: sudo apt install auditd -y && sudo systemctl enable --now auditd | "
        "RHEL: sudo yum install audit && sudo systemctl enable --now auditd"
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, _ = run_cmd(["systemctl", "is-active", "auditd"])
        if rc == 0 and out.strip() == "active":
            return Status.PASS, "auditd is active"
        # Fallback: check if auditd process is running
        rc2, out2, _ = run_cmd(["pgrep", "-x", "auditd"])
        if rc2 == 0:
            return Status.PASS, f"auditd process found (PID {out2})"
        return Status.FAIL, f"auditd is not running (systemctl: {out.strip() or 'unknown'})"


# ── LIN-006 ───────────────────────────────────────────────────────────────────

class SyslogRunning(BaseCheck):
    check_id = "LIN-006"
    title = "Syslog Service Running"
    severity = Severity.HIGH
    description = "A syslog daemon (rsyslog or syslog-ng) must be running to collect system events."
    remediation = (
        "Ubuntu/Debian: sudo systemctl enable --now rsyslog | "
        "RHEL/Fedora: sudo systemctl enable --now rsyslog"
    )

    def execute(self) -> tuple[Status, str]:
        for service in ("rsyslog", "syslog-ng", "syslog"):
            rc, out, _ = run_cmd(["systemctl", "is-active", service])
            if rc == 0 and out.strip() == "active":
                return Status.PASS, f"{service} is active"
        return Status.FAIL, "No syslog daemon found active (checked: rsyslog, syslog-ng, syslog)"


# ── LIN-007 ───────────────────────────────────────────────────────────────────

class AutomaticUpdates(BaseCheck):
    check_id = "LIN-007"
    title = "Automatic Security Updates Configured"
    severity = Severity.HIGH
    description = "Unattended security updates ensure CVEs are patched without manual intervention."
    remediation = (
        "Debian/Ubuntu: sudo apt install unattended-upgrades && "
        "sudo dpkg-reconfigure unattended-upgrades | "
        "RHEL/Fedora: sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer"
    )

    def execute(self) -> tuple[Status, str]:
        # Debian/Ubuntu: unattended-upgrades
        rc, _, _ = run_cmd(["dpkg", "-l", "unattended-upgrades"])
        if rc == 0:
            rc2, out2, _ = run_cmd(["systemctl", "is-enabled", "unattended-upgrades"])
            if rc2 == 0 and "enabled" in out2:
                return Status.PASS, "unattended-upgrades is installed and enabled"
            return Status.FAIL, "unattended-upgrades installed but service not enabled"

        # RHEL/Fedora: dnf-automatic
        rc3, _, _ = run_cmd(["rpm", "-q", "dnf-automatic"])
        if rc3 == 0:
            rc4, out4, _ = run_cmd(["systemctl", "is-enabled", "dnf-automatic-install.timer"])
            if rc4 == 0 and "enabled" in out4:
                return Status.PASS, "dnf-automatic is installed and timer enabled"
            return Status.FAIL, "dnf-automatic installed but timer not enabled"

        return Status.FAIL, "No automatic update tool found (unattended-upgrades or dnf-automatic)"


# ── LIN-008 ───────────────────────────────────────────────────────────────────

class PasswordMinLength(BaseCheck):
    check_id = "LIN-008"
    title = "Password Minimum Length ≥ 14"
    severity = Severity.HIGH
    description = "Shorter passwords are susceptible to brute-force. CIS recommends at least 14 characters."
    remediation = (
        "In /etc/security/pwquality.conf set: minlen = 14 | "
        "Or in /etc/login.defs set: PASS_MIN_LEN 14"
    )

    def execute(self) -> tuple[Status, str]:
        # Check pwquality.conf first
        content = read_file("/etc/security/pwquality.conf")
        if content:
            match = re.search(r"^\s*minlen\s*=\s*(\d+)", content, re.MULTILINE)
            if match:
                minlen = int(match.group(1))
                ok = minlen >= 14
                return (Status.PASS if ok else Status.FAIL), f"pwquality.conf minlen = {minlen}"

        # Fallback: /etc/login.defs
        content2 = read_file("/etc/login.defs")
        if content2:
            match2 = re.search(r"^\s*PASS_MIN_LEN\s+(\d+)", content2, re.MULTILINE)
            if match2:
                minlen = int(match2.group(1))
                ok = minlen >= 14
                return (Status.PASS if ok else Status.FAIL), f"login.defs PASS_MIN_LEN = {minlen}"

        return Status.FAIL, "Could not determine password minimum length from pwquality.conf or login.defs"


# ── LIN-009 ───────────────────────────────────────────────────────────────────

class PasswordComplexity(BaseCheck):
    check_id = "LIN-009"
    title = "Password Complexity Requirements Set"
    severity = Severity.MEDIUM
    description = "Passwords should require a mix of character classes to resist dictionary attacks."
    remediation = (
        "In /etc/security/pwquality.conf set: minclass = 3 (or set dcredit, ucredit, lcredit, ocredit)"
    )

    def execute(self) -> tuple[Status, str]:
        content = read_file("/etc/security/pwquality.conf")
        if content is None:
            return Status.SKIP, "/etc/security/pwquality.conf not found — pam_pwquality may not be installed"

        findings: list[str] = []
        minclass = re.search(r"^\s*minclass\s*=\s*(\d+)", content, re.MULTILINE)
        if minclass:
            val = int(minclass.group(1))
            if val >= 3:
                return Status.PASS, f"minclass = {val} (≥3 character classes required)"
            findings.append(f"minclass = {val} (too low)")

        credit_set = any(
            re.search(rf"^\s*{c}credit\s*=\s*-\d+", content, re.MULTILINE)
            for c in ("d", "u", "l", "o")
        )
        if credit_set:
            return Status.PASS, "Character class credits configured in pwquality.conf"

        return Status.FAIL, "No meaningful complexity requirements found in pwquality.conf"


# ── LIN-010 ───────────────────────────────────────────────────────────────────

class NoEmptyPasswords(BaseCheck):
    check_id = "LIN-010"
    title = "No Accounts with Empty Passwords"
    severity = Severity.CRITICAL
    description = "Accounts with empty passwords allow unauthenticated local login."
    remediation = (
        "Lock accounts with empty passwords: sudo passwd -l <username> | "
        "Or force a password change: sudo passwd <username>"
    )

    def execute(self) -> tuple[Status, str]:
        content = read_file("/etc/shadow")
        if content is None:
            # Try reading via awk if we can't directly read shadow
            _, out, _ = run_cmd(["awk", "-F:", "($2 == \"\") {print $1}", "/etc/shadow"])
            if out:
                return Status.FAIL, f"Accounts with empty passwords: {out}"
            return Status.SKIP, "/etc/shadow not readable (run as root for a complete check)"

        empty = []
        for line in content.splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[1] == "":
                empty.append(parts[0])

        if empty:
            return Status.FAIL, f"Accounts with empty passwords: {', '.join(empty)}"
        return Status.PASS, "No accounts with empty passwords found"


# ── LIN-011 ───────────────────────────────────────────────────────────────────

class EtcPasswdPermissions(BaseCheck):
    check_id = "LIN-011"
    title = "/etc/passwd Has Correct Permissions"
    severity = Severity.HIGH
    description = "/etc/passwd must be world-readable but not world-writable (mode 0644, owner root)."
    remediation = "Run: sudo chmod 644 /etc/passwd && sudo chown root:root /etc/passwd"

    def execute(self) -> tuple[Status, str]:
        try:
            st = os.stat("/etc/passwd")
        except OSError as e:
            return Status.ERROR, str(e)

        mode = oct(stat.S_IMODE(st.st_mode))
        owner_uid = st.st_uid
        issues: list[str] = []

        if owner_uid != 0:
            issues.append(f"owner UID = {owner_uid} (should be 0/root)")
        if stat.S_IMODE(st.st_mode) & 0o022:
            issues.append(f"mode {mode} allows group/other write")

        if issues:
            return Status.FAIL, f"/etc/passwd: {'; '.join(issues)}"
        return Status.PASS, f"/etc/passwd mode={mode}, owner=root"


# ── LIN-012 ───────────────────────────────────────────────────────────────────

class CoreDumpsRestricted(BaseCheck):
    check_id = "LIN-012"
    title = "Core Dumps Restricted"
    severity = Severity.LOW
    description = "Core dumps can expose sensitive data from memory and should be disabled for SUID programs."
    remediation = (
        "Add to /etc/security/limits.conf: * hard core 0 | "
        "Set in /etc/sysctl.conf: fs.suid_dumpable = 0 | Then: sudo sysctl -p"
    )

    def execute(self) -> tuple[Status, str]:
        # Check sysctl
        _, out, _ = run_cmd(["sysctl", "fs.suid_dumpable"])
        if out:
            match = re.search(r"=\s*(\d+)", out)
            if match:
                val = int(match.group(1))
                if val == 0:
                    return Status.PASS, f"fs.suid_dumpable = {val} (SUID core dumps disabled)"
                return Status.FAIL, f"fs.suid_dumpable = {val} (should be 0)"

        # Check limits.conf
        content = read_file("/etc/security/limits.conf")
        if content and re.search(r"^\s*\*\s+hard\s+core\s+0", content, re.MULTILINE):
            return Status.PASS, "limits.conf restricts core dumps (* hard core 0)"

        return Status.FAIL, "Core dumps do not appear to be restricted"


# ── Registry ──────────────────────────────────────────────────────────────────

CHECKS: list[type[BaseCheck]] = [
    DiskEncryption,
    FirewallEnabled,
    SSHRootLoginDisabled,
    SSHPasswordAuthDisabled,
    AuditdRunning,
    SyslogRunning,
    AutomaticUpdates,
    PasswordMinLength,
    PasswordComplexity,
    NoEmptyPasswords,
    EtcPasswdPermissions,
    CoreDumpsRestricted,
]


def run_all() -> list[CheckResult]:
    """Run all Linux checks and return results."""
    return [cls().run() for cls in CHECKS]
