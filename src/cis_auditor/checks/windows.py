"""CIS-aligned security checks for Windows 10/11 and Windows Server."""
from __future__ import annotations

import re
import sys

from cis_auditor.checks.base import BaseCheck, CheckResult, Severity, Status, run_cmd, run_powershell

# winreg is Windows-only — guard the import so this module can be imported on
# other platforms without crashing (checks will return SKIP).
try:
    import winreg  # type: ignore
    HAS_WINREG = True
except ImportError:
    HAS_WINREG = False


def _reg_get(hive: int, path: str, value: str):
    """Read a single registry value. Returns None on any error."""
    if not HAS_WINREG:
        return None
    try:
        with winreg.OpenKey(hive, path) as key:
            data, _ = winreg.QueryValueEx(key, value)
            return data
    except OSError:
        return None


# ── WIN-001 ───────────────────────────────────────────────────────────────────

class BitLockerEnabled(BaseCheck):
    check_id = "WIN-001"
    title = "BitLocker Enabled on OS Drive"
    severity = Severity.CRITICAL
    description = "BitLocker encrypts the OS drive, protecting data if the device is lost or stolen."
    remediation = (
        "Enable BitLocker: Start → Settings → Privacy & Security → Device Encryption. "
        "Or via Group Policy / MBAM for enterprise deployments."
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_powershell(
            "(Get-BitLockerVolume -MountPoint 'C:').ProtectionStatus"
        )
        if rc != 0:
            return Status.ERROR, f"PowerShell error: {err or out}"
        text = out.strip()
        if text == "1" or text.lower() == "on":
            return Status.PASS, "BitLocker protection is ON for C:"
        if text == "0" or text.lower() == "off":
            return Status.FAIL, "BitLocker protection is OFF for C:"
        return Status.ERROR, f"Unexpected output: {text}"


# ── WIN-002 ───────────────────────────────────────────────────────────────────

class WindowsFirewall(BaseCheck):
    check_id = "WIN-002"
    title = "Windows Firewall Enabled (All Profiles)"
    severity = Severity.HIGH
    description = "All three Windows Firewall profiles (Domain, Private, Public) must be enabled."
    remediation = (
        "Enable via: Windows Security → Firewall & Network Protection → enable each profile. "
        "Or: Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_powershell(
            "Get-NetFirewallProfile | Select-Object -Property Name,Enabled | "
            "Format-List"
        )
        if rc != 0:
            return Status.ERROR, f"PowerShell error: {err or out}"

        disabled = re.findall(r"Name\s*:\s*(\w+).*?Enabled\s*:\s*False", out, re.DOTALL)
        if disabled:
            return Status.FAIL, f"Firewall DISABLED for profile(s): {', '.join(disabled)}"
        enabled = re.findall(r"Enabled\s*:\s*True", out)
        if len(enabled) == 3:
            return Status.PASS, "Firewall enabled for all three profiles (Domain, Private, Public)"
        return Status.ERROR, f"Could not parse firewall profile output:\n{out[:300]}"


# ── WIN-003 ───────────────────────────────────────────────────────────────────

class WindowsDefender(BaseCheck):
    check_id = "WIN-003"
    title = "Windows Defender Real-Time Protection Enabled"
    severity = Severity.CRITICAL
    description = "Real-time protection detects and blocks malware before it can execute."
    remediation = (
        "Enable via Windows Security → Virus & Threat Protection → Real-time protection toggle. "
        "Ensure no Group Policy is forcing it off."
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_powershell(
            "(Get-MpComputerStatus).RealTimeProtectionEnabled"
        )
        if rc != 0:
            return Status.ERROR, f"PowerShell error: {err or out}"
        text = out.strip().lower()
        if text == "true":
            return Status.PASS, "Real-time protection is enabled"
        if text == "false":
            return Status.FAIL, "Real-time protection is DISABLED"
        return Status.ERROR, f"Unexpected output: {out.strip()}"


# ── WIN-004 ───────────────────────────────────────────────────────────────────

class SMBv1Disabled(BaseCheck):
    check_id = "WIN-004"
    title = "SMBv1 Protocol Disabled"
    severity = Severity.CRITICAL
    description = (
        "SMBv1 is exploited by ransomware (WannaCry, NotPetya). "
        "It must be disabled on all modern Windows systems."
    )
    remediation = (
        "Disable: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force | "
        "Also disable the client feature: Disable-WindowsOptionalFeature -Online "
        "-FeatureName SMB1Protocol -NoRestart"
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_powershell(
            "(Get-SmbServerConfiguration).EnableSMB1Protocol"
        )
        if rc != 0:
            return Status.ERROR, f"PowerShell error: {err or out}"
        text = out.strip().lower()
        if text == "false":
            return Status.PASS, "SMBv1 is disabled on this server"
        if text == "true":
            return Status.FAIL, "SMBv1 is ENABLED — this is a critical vulnerability"
        return Status.ERROR, f"Unexpected output: {out.strip()}"


# ── WIN-005 ───────────────────────────────────────────────────────────────────

class WindowsAutoUpdate(BaseCheck):
    check_id = "WIN-005"
    title = "Automatic Updates Configured"
    severity = Severity.HIGH
    description = "Windows Update should be set to auto-download and install security updates."
    remediation = (
        "Configure via Settings → Windows Update → Advanced Options → Automatic Updates. "
        "In enterprise environments, use WSUS or Windows Update for Business policies."
    )

    def execute(self) -> tuple[Status, str]:
        # AUOptions: 1=notify, 2=auto download, 3=auto download+notify install, 4=auto download+install
        val = _reg_get(
            winreg.HKEY_LOCAL_MACHINE if HAS_WINREG else 0,
            r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU",
            "AUOptions",
        ) if HAS_WINREG else None

        if val is not None:
            labels = {1: "Notify only", 2: "Auto download/notify install",
                      3: "Auto download/notify install", 4: "Auto download/install"}
            ok = val >= 3
            return (Status.PASS if ok else Status.FAIL), f"AUOptions = {val} ({labels.get(val, 'unknown')})"

        # Fallback: check Windows Update service is running
        rc, out, _ = run_powershell("(Get-Service wuauserv).Status")
        if rc == 0 and "running" in out.lower():
            return Status.PASS, "Windows Update service (wuauserv) is running"
        return Status.FAIL, "Could not confirm automatic updates are enabled"


# ── WIN-006 ───────────────────────────────────────────────────────────────────

class PasswordComplexity(BaseCheck):
    check_id = "WIN-006"
    title = "Password Complexity Policy Enabled"
    severity = Severity.HIGH
    description = "Password complexity requirements prevent weak credentials on local accounts."
    remediation = (
        "Enable: secpol.msc → Account Policies → Password Policy → "
        "Password must meet complexity requirements → Enabled"
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_cmd(["net", "accounts"])
        if rc != 0:
            return Status.ERROR, f"net accounts error: {err or out}"

        match = re.search(r"Minimum password length\s+(\d+)", out, re.IGNORECASE)
        min_len = int(match.group(1)) if match else None

        if min_len is not None:
            ok = min_len >= 12
            details = f"Minimum password length = {min_len}"
            if not ok:
                return Status.FAIL, f"{details} (CIS recommends ≥ 14)"
            return Status.PASS, details

        return Status.ERROR, "Could not parse password policy from net accounts output"


# ── WIN-007 ───────────────────────────────────────────────────────────────────

class AccountLockoutPolicy(BaseCheck):
    check_id = "WIN-007"
    title = "Account Lockout Policy Configured"
    severity = Severity.MEDIUM
    description = "Locking accounts after failed attempts blocks brute-force password attacks."
    remediation = (
        "Configure: secpol.msc → Account Policies → Account Lockout Policy → "
        "set threshold to 5 or fewer invalid attempts, duration to 15+ minutes."
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_cmd(["net", "accounts"])
        if rc != 0:
            return Status.ERROR, f"net accounts error: {err or out}"

        match = re.search(r"Lockout threshold\s+(\S+)", out, re.IGNORECASE)
        if not match:
            return Status.FAIL, "Account lockout policy not found in net accounts output"

        threshold_str = match.group(1)
        if threshold_str.lower() == "never":
            return Status.FAIL, "Lockout threshold = Never (accounts never lock out)"
        try:
            threshold = int(threshold_str)
        except ValueError:
            return Status.ERROR, f"Could not parse threshold: {threshold_str}"

        ok = threshold <= 5
        return (Status.PASS if ok else Status.FAIL), f"Lockout threshold = {threshold} attempts"


# ── WIN-008 ───────────────────────────────────────────────────────────────────

class GuestAccountDisabled(BaseCheck):
    check_id = "WIN-008"
    title = "Guest Account Disabled"
    severity = Severity.HIGH
    description = "The built-in Guest account provides unauthenticated access and must be disabled."
    remediation = "Run: net user Guest /active:no  (or disable via Computer Management → Local Users)"

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_cmd(["net", "user", "Guest"])
        if rc != 0:
            return Status.SKIP, "Guest account not found — may have been removed or renamed"
        match = re.search(r"Account active\s+(\S+)", out, re.IGNORECASE)
        if not match:
            return Status.ERROR, "Could not parse Guest account status"
        active = match.group(1).lower()
        if active in ("no", "false"):
            return Status.PASS, "Guest account is disabled"
        return Status.FAIL, f"Guest account is active ({active})"


# ── WIN-009 ───────────────────────────────────────────────────────────────────

class UACEnabled(BaseCheck):
    check_id = "WIN-009"
    title = "User Account Control (UAC) Enabled"
    severity = Severity.HIGH
    description = "UAC prevents privilege escalation by requiring explicit consent for elevated operations."
    remediation = (
        "Enable UAC: Control Panel → User Accounts → Change User Account Control settings → "
        "set to 'Notify me only when apps try to make changes'. "
        "Registry: HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System EnableLUA = 1"
    )

    def execute(self) -> tuple[Status, str]:
        val = _reg_get(
            winreg.HKEY_LOCAL_MACHINE if HAS_WINREG else 0,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "EnableLUA",
        ) if HAS_WINREG else None

        if val is None:
            return Status.ERROR, "Could not read EnableLUA from registry (run as Administrator)"
        if val == 1:
            return Status.PASS, "UAC is enabled (EnableLUA = 1)"
        return Status.FAIL, f"UAC is disabled (EnableLUA = {val})"


# ── WIN-010 ───────────────────────────────────────────────────────────────────

class RemoteDesktopNLA(BaseCheck):
    check_id = "WIN-010"
    title = "RDP Disabled or Network Level Authentication Required"
    severity = Severity.HIGH
    description = (
        "RDP should be disabled unless required; if enabled, NLA must be enforced "
        "to authenticate before a session is established."
    )
    remediation = (
        "Disable RDP: System Properties → Remote → uncheck 'Allow Remote Connections'. "
        "If RDP is needed, ensure 'Allow connections only from computers running Remote Desktop "
        "with Network Level Authentication' is checked."
    )

    def execute(self) -> tuple[Status, str]:
        rdp_disabled = _reg_get(
            winreg.HKEY_LOCAL_MACHINE if HAS_WINREG else 0,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server",
            "fDenyTSConnections",
        ) if HAS_WINREG else None

        if rdp_disabled == 1:
            return Status.PASS, "RDP is disabled (fDenyTSConnections = 1)"

        nla = _reg_get(
            winreg.HKEY_LOCAL_MACHINE if HAS_WINREG else 0,
            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "UserAuthentication",
        ) if HAS_WINREG else None

        if nla == 1:
            return Status.PASS, "RDP is enabled but NLA is enforced (UserAuthentication = 1)"
        if rdp_disabled == 0 and nla != 1:
            return Status.FAIL, "RDP is enabled without NLA — unauthenticated session negotiation possible"
        return Status.ERROR, "Could not determine RDP/NLA status from registry (run as Administrator)"


# ── WIN-011 ───────────────────────────────────────────────────────────────────

class AuditPolicyLogon(BaseCheck):
    check_id = "WIN-011"
    title = "Audit Policy: Logon Events (Success & Failure)"
    severity = Severity.HIGH
    description = "Auditing logon events captures both successful and failed authentication attempts."
    remediation = (
        "Configure: secpol.msc → Local Policies → Audit Policy → Audit logon events → "
        "check Success and Failure. Or: auditpol /set /subcategory:'Logon' /success:enable /failure:enable"
    )

    def execute(self) -> tuple[Status, str]:
        rc, out, err = run_cmd(
            ["auditpol", "/get", "/subcategory:Logon"]
        )
        if rc != 0:
            return Status.ERROR, f"auditpol error: {err or out}"
        if "Success and Failure" in out:
            return Status.PASS, "Logon audit captures Success and Failure"
        if "No Auditing" in out:
            return Status.FAIL, "Logon auditing is OFF — authentication events not logged"
        return Status.FAIL, f"Partial auditing: {out.strip()}"


# ── WIN-012 ───────────────────────────────────────────────────────────────────

class ScreenLockTimeout(BaseCheck):
    check_id = "WIN-012"
    title = "Screen Lock Timeout ≤ 10 Minutes"
    severity = Severity.MEDIUM
    description = "An idle screen lock prevents unauthorised physical access to unlocked sessions."
    remediation = (
        "Set via: Settings → Personalization → Lock Screen → Screen timeout settings → "
        "Screen timeout ≤ 10 minutes AND lock screen enabled. "
        "Or via Group Policy: Computer Configuration → Windows Settings → Security Settings → "
        "Local Policies → Security Options → Interactive logon: Machine inactivity limit"
    )

    def execute(self) -> tuple[Status, str]:
        # Check machine inactivity limit via registry
        val = _reg_get(
            winreg.HKEY_LOCAL_MACHINE if HAS_WINREG else 0,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "InactivityTimeoutSecs",
        ) if HAS_WINREG else None

        if val is not None:
            ok = 0 < val <= 600
            return (
                Status.PASS if ok else Status.FAIL,
                f"InactivityTimeoutSecs = {val}s ({val // 60}m {val % 60}s)",
            )

        # Fallback: check screen saver timeout via PowerShell
        rc, out, _ = run_powershell(
            "(Get-ItemProperty 'HKCU:\\Control Panel\\Desktop').ScreenSaveTimeOut"
        )
        if rc == 0 and out.strip().isdigit():
            secs = int(out.strip())
            ok = 0 < secs <= 600
            return (Status.PASS if ok else Status.FAIL), f"ScreenSaveTimeOut = {secs}s ({secs // 60}m)"

        return Status.ERROR, "Could not determine screen lock timeout — run as Administrator"


# ── Registry ──────────────────────────────────────────────────────────────────

CHECKS: list[type[BaseCheck]] = [
    BitLockerEnabled,
    WindowsFirewall,
    WindowsDefender,
    SMBv1Disabled,
    WindowsAutoUpdate,
    PasswordComplexity,
    AccountLockoutPolicy,
    GuestAccountDisabled,
    UACEnabled,
    RemoteDesktopNLA,
    AuditPolicyLogon,
    ScreenLockTimeout,
]


def run_all() -> list[CheckResult]:
    """Run all Windows checks and return results."""
    return [cls().run() for cls in CHECKS]
