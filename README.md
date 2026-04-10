# CIS Benchmark Auditor

A production-quality, cross-platform CLI tool that audits your system against the Center for Internet Security (CIS) Benchmark controls. It runs a suite of platform-specific security checks across macOS, Linux, and Windows, produces a weighted score (0–100) with a letter grade, and renders rich terminal, JSON, and HTML reports so you can identify and remediate security misconfigurations quickly.

---

## Supported Platforms

| Platform | Check prefix | Controls covered |
|---|---|---|
| macOS (Ventura / Sonoma / Sequoia) | `MAC-` | 12 checks |
| Linux (Debian/Ubuntu / RHEL/Fedora) | `LIN-` | 12 checks |
| Windows 10/11 / Server | `WIN-` | 12 checks |

---

## Requirements

- **Python 3.11+**
- **colorama** ≥ 0.4.6 (optional — enables colored terminal output)
- Some checks require elevated privileges (`sudo` on macOS/Linux, Administrator on Windows).

---

## Installation

```bash
# Clone the repository
git clone <repo-url>
cd cis-benchmark-auditor

# Minimal install (no color)
pip install -e .

# Install with optional colored output
pip install -e ".[color]"
```

---

## Usage

### Terminal output (default)

```bash
python -m cis_auditor
```

### HTML report

```bash
python -m cis_auditor --output html --report-dir ./reports
```

### All output formats simultaneously

```bash
python -m cis_auditor --output all
```

### Run specific checks only

```bash
python -m cis_auditor --check-id MAC-001 MAC-007
```

### List all available checks for the current platform

```bash
python -m cis_auditor --list-checks
```

### Show version

```bash
python -m cis_auditor --version
```

### Full argument reference

```
usage: cis-auditor [-h] [--output {terminal,json,html,all}] [--report-dir DIR]
                   [--check-id ID [ID ...]] [--list-checks] [--version]

optional arguments:
  -h, --help            show this help message and exit
  --output, -o          Output format (default: terminal)
  --report-dir, -d DIR  Directory to save json/html reports (default: ./reports)
  --check-id ID [...]   Run only specific checks by ID (e.g. MAC-001 LIN-003)
  --list-checks         Print all check IDs and titles for this platform and exit
  --version, -v         Show version and exit
```

---

## Output Formats

| Format | Description |
|---|---|
| `terminal` | Colorized pass/fail summary printed to stdout (requires optional `colorama`) |
| `json` | Machine-readable JSON report written to `--report-dir` |
| `html` | Self-contained dark-themed HTML report with score ring, severity cards, and filterable table |
| `all` | All three formats simultaneously |

---

## Checks Covered

### macOS

| ID | Title | Severity |
|---|---|---|
| MAC-001 | FileVault Full Disk Encryption | CRITICAL |
| MAC-002 | Application Firewall Enabled | HIGH |
| MAC-003 | Screen Lock Requires Password | HIGH |
| MAC-004 | Screen Lock Delay ≤ 5 Seconds | MEDIUM |
| MAC-005 | Automatic Software Updates Enabled | HIGH |
| MAC-006 | Gatekeeper Enabled | HIGH |
| MAC-007 | System Integrity Protection (SIP) Enabled | CRITICAL |
| MAC-008 | Remote Login (SSH) Disabled | HIGH |
| MAC-009 | SSH Daemon Configured Securely | HIGH |
| MAC-010 | Guest Account Disabled | HIGH |
| MAC-011 | Audit Daemon (auditd) Running | HIGH |
| MAC-012 | Bluetooth Disabled | LOW |

### Linux

| ID | Title | Severity |
|---|---|---|
| LIN-001 | LUKS Disk Encryption Present | CRITICAL |
| LIN-002 | Host Firewall Active | HIGH |
| LIN-003 | SSH Root Login Disabled | CRITICAL |
| LIN-004 | SSH Password Authentication Disabled | HIGH |
| LIN-005 | Audit Daemon (auditd) Running | HIGH |
| LIN-006 | Syslog Service Running | HIGH |
| LIN-007 | Automatic Security Updates Configured | HIGH |
| LIN-008 | Password Minimum Length ≥ 14 | HIGH |
| LIN-009 | Password Complexity Requirements Set | MEDIUM |
| LIN-010 | No Accounts with Empty Passwords | CRITICAL |
| LIN-011 | /etc/passwd Has Correct Permissions | HIGH |
| LIN-012 | Core Dumps Restricted | LOW |

### Windows

| ID | Title | Severity |
|---|---|---|
| WIN-001 | BitLocker Enabled on OS Drive | CRITICAL |
| WIN-002 | Windows Firewall Enabled (All Profiles) | HIGH |
| WIN-003 | Windows Defender Real-Time Protection Enabled | CRITICAL |
| WIN-004 | SMBv1 Protocol Disabled | CRITICAL |
| WIN-005 | Automatic Updates Configured | HIGH |
| WIN-006 | Password Complexity Policy Enabled | HIGH |
| WIN-007 | Account Lockout Policy Configured | MEDIUM |
| WIN-008 | Guest Account Disabled | HIGH |
| WIN-009 | User Account Control (UAC) Enabled | HIGH |
| WIN-010 | RDP Disabled or Network Level Authentication Required | HIGH |
| WIN-011 | Audit Policy: Logon Events (Success & Failure) | HIGH |
| WIN-012 | Screen Lock Timeout ≤ 10 Minutes | MEDIUM |

---

## Scoring

| Severity | Weight |
|---|---|
| CRITICAL | 40 |
| HIGH | 20 |
| MEDIUM | 10 |
| LOW | 5 |

- **PASS** earns the full weight for that check.
- **FAIL** earns 0.
- **SKIP** and **ERROR** are excluded from both numerator and denominator.

| Grade | Score range |
|---|---|
| A | ≥ 90 |
| B | ≥ 75 |
| C | ≥ 60 |
| D | ≥ 40 |
| F | < 40 |

---

## Permissions / Prerequisites

Several checks read privileged system state and will return `ERROR` or `SKIP` without the necessary permissions:

- **macOS**: `fdesetup`, `systemsetup`, `launchctl print system/*` — run with `sudo` for complete results.
- **Linux**: Reading `/etc/shadow`, `iptables -L` — run as `root` or with `sudo`.
- **Windows**: Registry reads and PowerShell cmdlets (`Get-BitLockerVolume`, `Get-MpComputerStatus`, `auditpol`) — run as Administrator.

---

## CI Integration

The tool exits with code **0** if the score is ≥ 60 (grade C or above), and **1** if the score falls below 60. This makes it straightforward to use as a gate in CI/CD pipelines:

```yaml
# Example GitHub Actions step
- name: CIS security audit
  run: python -m cis_auditor --output json --report-dir ./reports
```

A non-zero exit will fail the pipeline, prompting remediation before a build proceeds.

---

## Disclaimer

This tool is intended for **authorized use only** on systems you own or have explicit permission to audit. It is provided for educational and operational security purposes. The authors accept no liability for misuse. Always obtain proper authorization before running security checks against any system.
