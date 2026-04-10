"""CIS-aligned security checks for macOS (Ventura / Sonoma / Sequoia)."""
from __future__ import annotations

import re

from cis_auditor.checks.base import BaseCheck, CheckResult, Severity, Status, run_cmd, read_file


# ── MAC-001 ───────────────────────────────────────────────────────────────────

class FileVault(BaseCheck):
    check_id = "MAC-001"
    title = "FileVault Full Disk Encryption"
    severity = Severity.CRITICAL
    description = "FileVault encrypts the startup disk, protecting data if the device is lost or stolen."
    remediation = (
        "Enable FileVault: System Settings → Privacy & Security → FileVault → Turn On. "
        "Store the recovery key securely in your organisation's key management system."
    )

    def execute(self) -> tuple[Status, str]:
        _, out, err = run_cmd(["fdesetup", "status"])
        if not out and err:
            return Status.ERROR, err
        enabled = "FileVault is On" in out
        return (Status.PASS if enabled else Status.FAIL), out or "No output from fdesetup"


# ── MAC-002 ───────────────────────────────────────────────────────────────────

class ApplicationFirewall(BaseCheck):
    check_id = "MAC-002"
    title = "Application Firewall Enabled"
    severity = Severity.HIGH
    description = "The macOS application-layer firewall blocks inbound connections from unauthorised apps."
    remediation = (
        "Enable via System Settings → Network → Firewall, or run: "
        "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"
    )

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"]
        )
        try:
            state = int(out.strip())
        except ValueError:
            return Status.ERROR, f"Could not parse firewall state: '{out}'"
        label = {0: "disabled", 1: "enabled", 2: "enabled (block all incoming)"}.get(state, str(state))
        return (Status.PASS if state >= 1 else Status.FAIL), f"globalstate = {state} ({label})"


# ── MAC-003 ───────────────────────────────────────────────────────────────────

class ScreenLockEnabled(BaseCheck):
    check_id = "MAC-003"
    title = "Screen Lock Requires Password"
    severity = Severity.HIGH
    description = "The screen saver must require a password to prevent unauthorised physical access."
    remediation = (
        "Enable via System Settings → Lock Screen → Require password after screen saver begins."
    )

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.screensaver", "askForPassword"]
        )
        enabled = out.strip() == "1"
        return (Status.PASS if enabled else Status.FAIL), f"askForPassword = {out.strip() or 'not set'}"


# ── MAC-004 ───────────────────────────────────────────────────────────────────

class ScreenLockDelay(BaseCheck):
    check_id = "MAC-004"
    title = "Screen Lock Delay ≤ 5 Seconds"
    severity = Severity.MEDIUM
    description = "Password prompt should appear within 5 seconds of the screen saver activating."
    remediation = (
        "Set delay: sudo defaults write /Library/Preferences/com.apple.screensaver "
        "askForPasswordDelay -int 5"
    )

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.screensaver", "askForPasswordDelay"]
        )
        try:
            delay = float(out.strip())
        except ValueError:
            return Status.SKIP, "askForPasswordDelay not set; check MAC-003 first"
        ok = delay <= 5
        return (Status.PASS if ok else Status.FAIL), f"askForPasswordDelay = {delay}s"


# ── MAC-005 ───────────────────────────────────────────────────────────────────

class AutomaticUpdates(BaseCheck):
    check_id = "MAC-005"
    title = "Automatic Software Updates Enabled"
    severity = Severity.HIGH
    description = "Automatic update checks ensure security patches are applied promptly."
    remediation = (
        "Enable: System Settings → General → Software Update → Automatic Updates → check all boxes. "
        "Or run: sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate "
        "AutomaticCheckEnabled -bool true"
    )

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"]
        )
        enabled = out.strip() == "1"
        return (Status.PASS if enabled else Status.FAIL), f"AutomaticCheckEnabled = {out.strip() or 'not set'}"


# ── MAC-006 ───────────────────────────────────────────────────────────────────

class GatekeeperEnabled(BaseCheck):
    check_id = "MAC-006"
    title = "Gatekeeper Enabled"
    severity = Severity.HIGH
    description = "Gatekeeper restricts app execution to notarised and code-signed software."
    remediation = "Run: sudo spctl --master-enable"

    def execute(self) -> tuple[Status, str]:
        _, out, err = run_cmd(["spctl", "--status"])
        text = out or err
        enabled = "assessments enabled" in text.lower()
        return (Status.PASS if enabled else Status.FAIL), text or "No output from spctl"


# ── MAC-007 ───────────────────────────────────────────────────────────────────

class SystemIntegrityProtection(BaseCheck):
    check_id = "MAC-007"
    title = "System Integrity Protection (SIP) Enabled"
    severity = Severity.CRITICAL
    description = "SIP prevents unauthorised code from modifying protected system files and processes."
    remediation = (
        "Re-enable SIP: boot into Recovery Mode (hold Power on Apple Silicon, "
        "hold Cmd+R on Intel) → Utilities → Terminal → csrutil enable → restart."
    )

    def execute(self) -> tuple[Status, str]:
        _, out, err = run_cmd(["csrutil", "status"])
        text = out or err
        enabled = "enabled" in text.lower() and "disabled" not in text.lower()
        return (Status.PASS if enabled else Status.FAIL), text or "No output from csrutil"


# ── MAC-008 ───────────────────────────────────────────────────────────────────

class RemoteLoginDisabled(BaseCheck):
    check_id = "MAC-008"
    title = "Remote Login (SSH) Disabled"
    severity = Severity.HIGH
    description = "SSH remote login should be disabled unless explicitly required and managed."
    remediation = (
        "Disable: System Settings → General → Sharing → uncheck Remote Login. "
        "Or run: sudo systemsetup -setremotelogin off"
    )

    def execute(self) -> tuple[Status, str]:
        _, out, err = run_cmd(["systemsetup", "-getremotelogin"])
        text = out or err
        if not text:
            return Status.ERROR, "No output from systemsetup — try running with sudo"
        disabled = "remote login: off" in text.lower()
        return (Status.PASS if disabled else Status.FAIL), text


# ── MAC-009 ───────────────────────────────────────────────────────────────────

class SSHConfiguration(BaseCheck):
    check_id = "MAC-009"
    title = "SSH Daemon Configured Securely"
    severity = Severity.HIGH
    description = "If SSH is enabled, root login and password authentication must be disabled."
    remediation = (
        "In /etc/ssh/sshd_config set: PermitRootLogin no | PasswordAuthentication no | "
        "MaxAuthTries 4 | Protocol 2. Then: sudo launchctl kickstart -k system/com.openssh.sshd"
    )

    def execute(self) -> tuple[Status, str]:
        content = read_file("/etc/ssh/sshd_config")
        if content is None:
            return Status.SKIP, "sshd_config not found — SSH may not be installed"

        issues: list[str] = []
        if re.search(r"^\s*PermitRootLogin\s+yes", content, re.MULTILINE | re.IGNORECASE):
            issues.append("PermitRootLogin yes")
        if re.search(r"^\s*PasswordAuthentication\s+yes", content, re.MULTILINE | re.IGNORECASE):
            issues.append("PasswordAuthentication yes")
        if not re.search(r"^\s*Protocol\s+2", content, re.MULTILINE | re.IGNORECASE):
            issues.append("Protocol not explicitly set to 2")

        if issues:
            return Status.FAIL, "Insecure settings found: " + ", ".join(issues)
        return Status.PASS, "PermitRootLogin and PasswordAuthentication are restricted"


# ── MAC-010 ───────────────────────────────────────────────────────────────────

class GuestAccountDisabled(BaseCheck):
    check_id = "MAC-010"
    title = "Guest Account Disabled"
    severity = Severity.HIGH
    description = "The Guest account allows unauthenticated local access and should be disabled."
    remediation = (
        "Disable: System Settings → Users & Groups → Guest User → toggle off. "
        "Or run: sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false"
    )

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"]
        )
        disabled = out.strip() == "0"
        # If key is missing, guest is off by default on modern macOS
        if not out.strip():
            return Status.PASS, "GuestEnabled key not present (guest is off by default)"
        return (Status.PASS if disabled else Status.FAIL), f"GuestEnabled = {out.strip()}"


# ── MAC-011 ───────────────────────────────────────────────────────────────────

class AuditLogging(BaseCheck):
    check_id = "MAC-011"
    title = "Audit Daemon (auditd) Running"
    severity = Severity.HIGH
    description = "The BSM audit daemon logs security-relevant system events for forensic purposes."
    remediation = (
        "Enable: sudo launchctl load -w "
        "/System/Library/LaunchDaemons/com.apple.auditd.plist"
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_cmd(["launchctl", "print", "system/com.apple.auditd"])
        running = rc == 0 and "state = running" in out.lower()
        if running:
            return Status.PASS, "auditd is running"
        # Fallback check
        rc2, out2, _ = run_cmd(["launchctl", "list", "com.apple.auditd"])
        if rc2 == 0:
            return Status.PASS, "auditd service is loaded"
        return Status.FAIL, "auditd does not appear to be running"


# ── MAC-012 ───────────────────────────────────────────────────────────────────

class BluetoothStatus(BaseCheck):
    check_id = "MAC-012"
    title = "Bluetooth Disabled"
    severity = Severity.LOW
    description = "Bluetooth should be disabled when not in use to reduce the wireless attack surface."
    remediation = "Disable: System Settings → Bluetooth → Turn Bluetooth Off."

    def execute(self) -> tuple[Status, str]:
        _, out, _ = run_cmd(
            ["defaults", "read", "/Library/Preferences/com.apple.Bluetooth", "ControllerPowerState"]
        )
        if not out.strip():
            return Status.SKIP, "Could not read Bluetooth power state"
        disabled = out.strip() == "0"
        return (
            Status.PASS if disabled else Status.FAIL,
            f"ControllerPowerState = {out.strip()} ({'off' if disabled else 'on'})",
        )


# ── Registry ──────────────────────────────────────────────────────────────────

CHECKS: list[type[BaseCheck]] = [
    FileVault,
    ApplicationFirewall,
    ScreenLockEnabled,
    ScreenLockDelay,
    AutomaticUpdates,
    GatekeeperEnabled,
    SystemIntegrityProtection,
    RemoteLoginDisabled,
    SSHConfiguration,
    GuestAccountDisabled,
    AuditLogging,
    BluetoothStatus,
]


def run_all() -> list[CheckResult]:
    """Run all macOS checks and return results."""
    return [cls().run() for cls in CHECKS]
